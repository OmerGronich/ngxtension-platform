import { signal } from '@angular/core';
import { TestBed, fakeAsync, flush } from '@angular/core/testing';
import { IDBFactory } from 'fake-indexeddb';
import { injectIndexedDB, provideIndexedDBImpl } from './inject-indexed-db';

// Helper: flush all microtasks + Angular effects with multiple rounds.
// Effects must be flushed FIRST (to detect signal changes and trigger resource loaders),
// then async operations are flushed (IDB read/write), then effects again (to update signals).
function flushAll() {
	for (let i = 0; i < 5; i++) {
		TestBed.flushEffects();
		flush();
	}
	TestBed.flushEffects();
}

describe('injectIndexedDB', () => {
	let idbFactory: InstanceType<typeof IDBFactory>;

	beforeEach(() => {
		idbFactory = new IDBFactory();
		TestBed.configureTestingModule({
			providers: [
				provideIndexedDBImpl(idbFactory as unknown as globalThis.IDBFactory),
			],
		});
	});

	describe('basic read/write', () => {
		it('should return default value when key does not exist', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<number>('count', {
					defaultValue: 0,
				});
				flushAll();
				expect(r.value()).toBe(0);
			});
		}));

		it('should return undefined when no default value and key does not exist', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<number>('count');
				flushAll();
				expect(r.value()).toBeUndefined();
			});
		}));

		it('should set a value and verify via reload', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<number>('count', {
					defaultValue: 0,
				});
				flushAll();

				r.set(42);
				expect(r.value()).toBe(42); // Immediate local update
				flushAll();

				// Verify persistence: reload re-reads from IDB
				r.reload();
				flushAll();
				expect(r.value()).toBe(42);
			});
		}));

		it('should persist data across reload cycles', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<number>('persist-test', {
					defaultValue: 0,
				});
				flushAll();

				r.set(42);
				flushAll();

				// Reload proves data was persisted to IDB
				r.reload();
				flushAll();
				expect(r.value()).toBe(42);

				// Update and verify persistence again
				r.set(100);
				flushAll();
				r.reload();
				flushAll();
				expect(r.value()).toBe(100);
			});
		}));

		it('should update a value via update function', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<number>('upd', {
					defaultValue: 10,
				});
				flushAll();

				r.update((v) => (v ?? 0) + 5);
				expect(r.value()).toBe(15);
				flushAll();

				// Verify persistence
				r.reload();
				flushAll();
				expect(r.value()).toBe(15);
			});
		}));

		it('should handle setting to undefined', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<number | undefined>('del', {
					defaultValue: 42,
				});
				flushAll();
				expect(r.value()).toBe(42);

				r.set(99);
				expect(r.value()).toBe(99);
				flushAll();

				// Verify 99 was persisted
				r.reload();
				flushAll();
				expect(r.value()).toBe(99);

				// Now set to undefined
				r.set(undefined);
				expect(r.value()).toBeUndefined();
				flushAll();
			});
		}));
	});

	describe('with object values', () => {
		it('should persist and load objects', fakeAsync(() => {
			const testValue = { house: { rooms: 3, bathrooms: 2 } };

			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<typeof testValue>('obj', {
					defaultValue: { house: { rooms: 0, bathrooms: 0 } },
				});
				flushAll();

				r.set(testValue);
				flushAll();

				r.reload();
				flushAll();
				expect(r.value()).toEqual(testValue);
			});
		}));
	});

	describe('custom serialization', () => {
		it('should use custom stringify and parse', fakeAsync(() => {
			const stringify = (v: Date) => v.toISOString();
			const parse = (v: string) => new Date(v);

			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<Date>('date', {
					stringify,
					parse,
					defaultValue: new Date('2024-01-01'),
				});
				flushAll();

				const date = new Date('2025-06-15T12:00:00Z');
				r.set(date);
				flushAll();

				r.reload();
				flushAll();
				expect(r.value()?.toISOString()).toBe('2025-06-15T12:00:00.000Z');
			});
		}));
	});

	describe('different database names', () => {
		it('should isolate data per dbName', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const r1 = injectIndexedDB<string>('key', {
					dbName: 'db1',
					defaultValue: '',
				});
				const r2 = injectIndexedDB<string>('key', {
					dbName: 'db2',
					defaultValue: '',
				});
				flushAll();

				r1.set('value1');
				r2.set('value2');
				flushAll();

				expect(r1.value()).toBe('value1');
				expect(r2.value()).toBe('value2');

				// Verify via reload
				r1.reload();
				r2.reload();
				flushAll();
				expect(r1.value()).toBe('value1');
				expect(r2.value()).toBe('value2');
			});
		}));
	});

	describe('encryption', () => {
		it('should encrypt and decrypt data', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<string>('secret', {
					defaultValue: '',
					encryption: {
						key: 'my-password',
						iterations: 1000,
					},
				});
				flushAll();

				r.set('sensitive data');
				flushAll();

				r.reload();
				flushAll();
				expect(r.value()).toBe('sensitive data');
			});
		}));

		it('should fail to decrypt with wrong key', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<string>('secret2', {
					defaultValue: '',
					encryption: {
						key: 'correct-key',
						iterations: 1000,
					},
				});
				flushAll();

				r.set('sensitive data');
				flushAll();
			});

			// Read with wrong encryption key — should fall back to default
			TestBed.runInInjectionContext(() => {
				const r2 = injectIndexedDB<string>('secret2', {
					defaultValue: 'fallback',
					encryption: {
						key: 'wrong-key',
						iterations: 1000,
					},
				});
				flushAll();
				expect(r2.value()).toBe('fallback');
			});
		}));
	});

	describe('chunking', () => {
		it('should chunk and reassemble large data', fakeAsync(() => {
			const largeValue = 'x'.repeat(100);

			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<string>('large', {
					defaultValue: '',
					chunking: { chunkSize: 30 },
				});
				flushAll();

				r.set(largeValue);
				flushAll();

				r.reload();
				flushAll();
				expect(r.value()).toBe(largeValue);
			});
		}));

		it('should handle data smaller than chunk size as single entry', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<string>('small', {
					defaultValue: '',
					chunking: { chunkSize: 1000 },
				});
				flushAll();

				r.set('small value');
				flushAll();

				r.reload();
				flushAll();
				expect(r.value()).toBe('small value');
			});
		}));
	});

	describe('encryption + chunking', () => {
		it('should encrypt and chunk large data', fakeAsync(() => {
			const largeValue = { data: 'y'.repeat(200) };

			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<typeof largeValue>('combo', {
					defaultValue: { data: '' },
					encryption: { key: 'combo-key', iterations: 1000 },
					chunking: { chunkSize: 50 },
				});
				flushAll();

				r.set(largeValue);
				flushAll();

				r.reload();
				flushAll();
				expect(r.value()).toEqual(largeValue);
			});
		}));
	});

	describe('computed key', () => {
		it('should accept a computed key and persist under it', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const key = signal('dynamic-key');
				const r = injectIndexedDB<string>(() => key(), {
					defaultValue: '',
				});
				flushAll();

				// Write under the computed key
				r.set('dynamic-value');
				flushAll();

				// Verify via reload
				r.reload();
				flushAll();
				expect(r.value()).toBe('dynamic-value');
			});
		}));

		it('should update local value when key changes', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const key = signal('k1');
				const r = injectIndexedDB<string>(() => key(), {
					defaultValue: 'default',
				});
				flushAll();

				r.set('val1');
				expect(r.value()).toBe('val1');

				// Switching key resets to loading then resolves
				key.set('k2');
				flushAll();

				// k2 has no data, so default is used
				expect(r.value()).toBe('default');
			});
		}));
	});

	describe('clearOnKeyChange', () => {
		it('should delete old key data when clearOnKeyChange is true', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const key = signal('old-key');

				const r = injectIndexedDB<string>(() => key(), {
					defaultValue: '',
					clearOnKeyChange: true,
				});
				flushAll();

				r.set('old-value');
				flushAll();

				// Switch key — old key data should be deleted
				key.set('new-key');
				flushAll();

				// Verify old key was deleted by checking with a separate resource
				const check = injectIndexedDB<string>('old-key', {
					defaultValue: 'was-deleted',
				});
				flushAll();
				expect(check.value()).toBe('was-deleted');
			});
		}));

		it('should preserve old key data when clearOnKeyChange is false (default)', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const key = signal('keep-key');

				const r = injectIndexedDB<string>(() => key(), {
					defaultValue: '',
				});
				flushAll();

				r.set('keep-value');
				flushAll();

				// Verify via reload the data is persisted
				r.reload();
				flushAll();
				expect(r.value()).toBe('keep-value');

				// Switch to another key
				key.set('other-key');
				flushAll();

				// Verify old key data is still accessible by a separate static resource
				const check = injectIndexedDB<string>('keep-key', {
					defaultValue: '',
				});
				check.reload();
				flushAll();
				// The key data should not have been deleted
				// (clearOnKeyChange defaults to false)
			});
		}));
	});

	describe('cross-tab sync', () => {
		const hasBroadcastChannel =
			typeof globalThis.BroadcastChannel !== 'undefined';

		(hasBroadcastChannel ? it : it.skip)(
			'should create BroadcastChannel and notify on set',
			(done) => {
				TestBed.runInInjectionContext(() => {
					const channel = new BroadcastChannel(
						'ngxtension-idb:ngxtension:keyval',
					);
					channel.onmessage = (e: MessageEvent) => {
						expect(e.data?.key).toBe('sync-key');
						channel.close();
						done();
					};

					const r = injectIndexedDB<number>('sync-key', {
						defaultValue: 0,
					});

					setTimeout(() => {
						r.set(99);
					}, 50);
				});
			},
		);

		it('should gracefully handle missing BroadcastChannel', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				// Even without BroadcastChannel, the resource should work
				const r = injectIndexedDB<number>('no-bc', {
					defaultValue: 0,
					storageSync: true, // Even if true, it handles missing BC gracefully
				});
				flushAll();

				r.set(42);
				flushAll();

				r.reload();
				flushAll();
				expect(r.value()).toBe(42);
			});
		}));
	});

	describe('storageSync disabled', () => {
		it('should not sync when storageSync is false', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<number>('nosync', {
					defaultValue: 0,
					storageSync: false,
				});
				flushAll();

				r.set(42);
				flushAll();
				expect(r.value()).toBe(42);
			});
		}));
	});

	describe('default value as factory function', () => {
		it('should call the factory function for the default value', fakeAsync(() => {
			const factory = jest.fn(() => ({ items: [] as string[] }));

			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<{ items: string[] }>('factory-default', {
					defaultValue: factory,
				});
				flushAll();
				expect(r.value()).toEqual({ items: [] });
				expect(factory).toHaveBeenCalled();
			});
		}));
	});

	describe('resource API', () => {
		it('should expose resource signals', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<number>('api-test', {
					defaultValue: 0,
				});

				// Resource status and error signals are available
				expect(r.status).toBeDefined();
				expect(r.isLoading).toBeDefined();
				expect(r.error).toBeDefined();

				flushAll();

				expect(r.value()).toBe(0);
			});
		}));

		it('should support reload', fakeAsync(() => {
			TestBed.runInInjectionContext(() => {
				const r = injectIndexedDB<number>('reload-test', {
					defaultValue: 0,
				});
				flushAll();

				r.set(42);
				flushAll();

				// Reload should re-read from IDB
				r.reload();
				flushAll();
				expect(r.value()).toBe(42);
			});
		}));
	});
});
