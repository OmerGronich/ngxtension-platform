import {
	computed,
	DestroyRef,
	inject,
	InjectionToken,
	type Injector,
	resource,
	type ResourceRef,
	untracked,
} from '@angular/core';
import { assertInjector } from 'ngxtension/assert-injector';

// ============================================================
// Types
// ============================================================

/**
 * Options for data encryption using AES-GCM with PBKDF2 key derivation.
 */
export interface IndexedDBEncryptionOptions {
	/**
	 * Encryption key (password string).
	 * Internally derived into an AES-GCM CryptoKey using PBKDF2 with SHA-512.
	 */
	key: string;
	/**
	 * Number of PBKDF2 iterations for key derivation.
	 * Higher values are more secure but slower.
	 * @default 100_000
	 */
	iterations?: number;
}

/**
 * Options for splitting large values into chunks.
 */
export interface IndexedDBChunkingOptions {
	/**
	 * Maximum character count per chunk.
	 * Values exceeding this size are split into multiple IndexedDB entries.
	 * @default 25_000
	 */
	chunkSize?: number;
}

export interface IndexedDBOptionsBase<T> {
	/**
	 * IndexedDB database name.
	 * @default 'ngxtension'
	 */
	dbName?: string;
	/**
	 * IndexedDB object store name.
	 * @default 'keyval'
	 */
	storeName?: string;
	/**
	 * Enable encryption of stored data.
	 * Uses AES-GCM with PBKDF2-derived keys.
	 */
	encryption?: IndexedDBEncryptionOptions;
	/**
	 * Enable chunking for large data.
	 * Splits data into smaller pieces for better IndexedDB performance.
	 */
	chunking?: IndexedDBChunkingOptions;
	/**
	 * Override the default JSON.stringify for custom serialization.
	 */
	stringify?: (value: T) => string;
	/**
	 * Override the default JSON.parse for custom deserialization.
	 */
	parse?: (value: string) => T;
	/**
	 * Injector for the Injection Context.
	 */
	injector?: Injector;
	/**
	 * Whether to sync across browser tabs using BroadcastChannel.
	 * @default true
	 */
	storageSync?: boolean;
}

export type IndexedDBOptionsNoDefault<T> = IndexedDBOptionsBase<T>;

export type IndexedDBOptionsWithDefaultValue<T> = IndexedDBOptionsBase<T> & {
	/**
	 * Default value for the signal.
	 * Used while loading from IndexedDB and when the key doesn't exist.
	 */
	defaultValue: T | (() => T);
};

type ClearOnKeyChange = {
	/**
	 * Whether to delete IndexedDB data when the computed key changes.
	 * @default false
	 */
	clearOnKeyChange?: boolean;
};

export type IndexedDBOptionsComputedNoDefault<T> = IndexedDBOptionsBase<T> &
	ClearOnKeyChange;

export type IndexedDBOptionsComputedWithDefaultValue<T> =
	IndexedDBOptionsWithDefaultValue<T> & ClearOnKeyChange;

export type IndexedDBOptions<T> =
	| IndexedDBOptionsNoDefault<T>
	| IndexedDBOptionsWithDefaultValue<T>
	| IndexedDBOptionsComputedNoDefault<T>
	| IndexedDBOptionsComputedWithDefaultValue<T>;

// ============================================================
// InjectionToken
// ============================================================

export const NGXTENSION_INDEXED_DB = new InjectionToken<IDBFactory>(
	'NGXTENSION_INDEXED_DB',
	{
		providedIn: 'platform',
		factory: () => globalThis.indexedDB,
	},
);

export function provideIndexedDBImpl(impl: IDBFactory) {
	return { provide: NGXTENSION_INDEXED_DB, useValue: impl };
}

// ============================================================
// IDB Helpers
// ============================================================

// WeakMap keyed by IDBFactory for proper test isolation —
// each factory instance maintains its own connection cache.
const dbCacheByFactory = new WeakMap<
	object,
	Map<string, Promise<IDBDatabase>>
>();

function openDB(
	idbFactory: IDBFactory,
	dbName: string,
	storeName: string,
): Promise<IDBDatabase> {
	let factoryCache = dbCacheByFactory.get(idbFactory);
	if (!factoryCache) {
		factoryCache = new Map();
		dbCacheByFactory.set(idbFactory, factoryCache);
	}

	// Use separate databases per (dbName, storeName) pair to avoid version conflicts
	const actualDbName = `${dbName}__${storeName}`;
	const cached = factoryCache.get(actualDbName);
	if (cached) return cached;

	const promise = new Promise<IDBDatabase>((resolve, reject) => {
		const request = idbFactory.open(actualDbName, 1);
		request.onupgradeneeded = () => {
			const db = request.result;
			if (!db.objectStoreNames.contains(storeName)) {
				db.createObjectStore(storeName);
			}
		};
		request.onsuccess = () => resolve(request.result);
		request.onerror = () => {
			factoryCache!.delete(actualDbName);
			reject(request.error);
		};
	});

	factoryCache.set(actualDbName, promise);
	return promise;
}

function idbGet(
	db: IDBDatabase,
	storeName: string,
	key: IDBValidKey,
): Promise<unknown> {
	return new Promise((resolve, reject) => {
		const tx = db.transaction(storeName, 'readonly');
		const store = tx.objectStore(storeName);
		const request = store.get(key);
		request.onsuccess = () => resolve(request.result);
		request.onerror = () => reject(request.error);
	});
}

function idbBatch(
	db: IDBDatabase,
	storeName: string,
	ops: Array<{ type: 'put' | 'delete'; key: IDBValidKey; value?: unknown }>,
): Promise<void> {
	return new Promise((resolve, reject) => {
		const tx = db.transaction(storeName, 'readwrite');
		const store = tx.objectStore(storeName);
		for (const op of ops) {
			if (op.type === 'put') {
				store.put(op.value, op.key);
			} else {
				store.delete(op.key);
			}
		}
		tx.oncomplete = () => resolve();
		tx.onerror = () => reject(tx.error);
	});
}

// ============================================================
// Encryption Helpers
// ============================================================

const cryptoKeyCache = new Map<string, Promise<CryptoKey>>();

function deriveEncryptionKey(
	password: string,
	salt: Uint8Array,
	iterations: number,
): Promise<CryptoKey> {
	const cacheKey = `${password}\x00${iterations}\x00${salt.toString()}`;
	const cached = cryptoKeyCache.get(cacheKey);
	if (cached) return cached;

	const promise = (async () => {
		const keyMaterial = await crypto.subtle.importKey(
			'raw',
			new TextEncoder().encode(password),
			{ name: 'PBKDF2' },
			false,
			['deriveKey'],
		);
		return crypto.subtle.deriveKey(
			{ name: 'PBKDF2', salt, iterations, hash: 'SHA-512' },
			keyMaterial,
			{ name: 'AES-GCM', length: 256 },
			false,
			['encrypt', 'decrypt'],
		);
	})();

	cryptoKeyCache.set(cacheKey, promise);
	return promise;
}

async function encryptString(
	plaintext: string,
	cryptoKey: CryptoKey,
): Promise<{ iv: Uint8Array; ct: Uint8Array }> {
	const iv = crypto.getRandomValues(new Uint8Array(12));
	const ciphertext = await crypto.subtle.encrypt(
		{ name: 'AES-GCM', iv },
		cryptoKey,
		new TextEncoder().encode(plaintext),
	);
	return { iv, ct: new Uint8Array(ciphertext) };
}

async function decryptString(
	iv: Uint8Array,
	ct: Uint8Array,
	cryptoKey: CryptoKey,
): Promise<string> {
	const plaintext = await crypto.subtle.decrypt(
		{ name: 'AES-GCM', iv: new Uint8Array(iv) },
		cryptoKey,
		new Uint8Array(ct),
	);
	return new TextDecoder().decode(plaintext);
}

// ============================================================
// Chunking Helpers
// ============================================================

function splitIntoChunks(str: string, chunkSize: number): string[] {
	if (str.length <= chunkSize) return [str];
	const chunks: string[] = [];
	for (let i = 0; i < str.length; i += chunkSize) {
		chunks.push(str.slice(i, i + chunkSize));
	}
	return chunks;
}

function makeChunkKey(baseKey: string, index: number): string {
	return `${baseKey}\x00chunk\x00${index}`;
}

// ============================================================
// Storage Format
// ============================================================

interface ChunkedMeta {
	__ngxtension_chunked: true;
	count: number;
}

interface EncryptedEntry {
	__ngxtension_encrypted: true;
	iv: Uint8Array;
	ct: Uint8Array;
}

function isChunkedMeta(v: unknown): v is ChunkedMeta {
	return (
		typeof v === 'object' &&
		v !== null &&
		(v as ChunkedMeta).__ngxtension_chunked === true
	);
}

function isEncryptedEntry(v: unknown): v is EncryptedEntry {
	return (
		typeof v === 'object' &&
		v !== null &&
		(v as EncryptedEntry).__ngxtension_encrypted === true
	);
}

// ============================================================
// Read / Write / Delete
// ============================================================

interface StorageContext {
	db: IDBDatabase;
	storeName: string;
	cryptoKey?: CryptoKey;
	chunkSize?: number;
	stringify: (value: unknown) => string;
	parse: (value: string) => unknown;
}

async function readFromIDB<T>(
	ctx: StorageContext,
	key: string,
): Promise<T | undefined> {
	const entry = await idbGet(ctx.db, ctx.storeName, key);
	if (entry === undefined) return undefined;

	// Chunked data
	if (isChunkedMeta(entry)) {
		const parts: string[] = [];
		for (let i = 0; i < entry.count; i++) {
			const chunk = await idbGet(ctx.db, ctx.storeName, makeChunkKey(key, i));
			if (chunk === undefined) return undefined; // Missing chunk — corrupted
			if (isEncryptedEntry(chunk)) {
				if (!ctx.cryptoKey) return undefined;
				parts.push(await decryptString(chunk.iv, chunk.ct, ctx.cryptoKey));
			} else {
				parts.push(chunk as string);
			}
		}
		return ctx.parse(parts.join('')) as T;
	}

	// Encrypted data (non-chunked)
	if (isEncryptedEntry(entry)) {
		if (!ctx.cryptoKey) return undefined;
		const plaintext = await decryptString(entry.iv, entry.ct, ctx.cryptoKey);
		return ctx.parse(plaintext) as T;
	}

	// Plain string data
	return ctx.parse(entry as string) as T;
}

async function writeToIDB<T>(
	ctx: StorageContext,
	key: string,
	value: T,
): Promise<void> {
	const serialized = ctx.stringify(value);
	const ops: Array<{
		type: 'put' | 'delete';
		key: IDBValidKey;
		value?: unknown;
	}> = [];

	// Clean up any existing chunks
	const existing = await idbGet(ctx.db, ctx.storeName, key);
	if (isChunkedMeta(existing)) {
		for (let i = 0; i < existing.count; i++) {
			ops.push({ type: 'delete', key: makeChunkKey(key, i) });
		}
	}

	const shouldChunk =
		ctx.chunkSize != null && serialized.length > ctx.chunkSize;

	if (shouldChunk) {
		const chunks = splitIntoChunks(serialized, ctx.chunkSize!);

		// Metadata entry
		ops.push({
			type: 'put',
			key,
			value: {
				__ngxtension_chunked: true,
				count: chunks.length,
			} satisfies ChunkedMeta,
		});

		// Individual chunks
		for (let i = 0; i < chunks.length; i++) {
			if (ctx.cryptoKey) {
				const enc = await encryptString(chunks[i], ctx.cryptoKey);
				ops.push({
					type: 'put',
					key: makeChunkKey(key, i),
					value: {
						__ngxtension_encrypted: true,
						iv: enc.iv,
						ct: enc.ct,
					} satisfies EncryptedEntry,
				});
			} else {
				ops.push({
					type: 'put',
					key: makeChunkKey(key, i),
					value: chunks[i],
				});
			}
		}
	} else {
		// Single entry
		if (ctx.cryptoKey) {
			const enc = await encryptString(serialized, ctx.cryptoKey);
			ops.push({
				type: 'put',
				key,
				value: {
					__ngxtension_encrypted: true,
					iv: enc.iv,
					ct: enc.ct,
				} satisfies EncryptedEntry,
			});
		} else {
			ops.push({ type: 'put', key, value: serialized });
		}
	}

	await idbBatch(ctx.db, ctx.storeName, ops);
}

async function deleteFromIDB(ctx: StorageContext, key: string): Promise<void> {
	const ops: Array<{
		type: 'put' | 'delete';
		key: IDBValidKey;
		value?: unknown;
	}> = [];

	const existing = await idbGet(ctx.db, ctx.storeName, key);
	if (isChunkedMeta(existing)) {
		for (let i = 0; i < existing.count; i++) {
			ops.push({ type: 'delete', key: makeChunkKey(key, i) });
		}
	}
	ops.push({ type: 'delete', key });

	await idbBatch(ctx.db, ctx.storeName, ops);
}

// ============================================================
// Utility Helpers
// ============================================================

function isFunction(value: unknown): value is (...args: unknown[]) => unknown {
	return typeof value === 'function';
}

function getDefaultValue<R>(
	defaultValue: R | (() => R) | undefined,
): R | undefined {
	return isFunction(defaultValue) ? defaultValue() : defaultValue;
}

function isOptionsWithDefault<T>(
	options: IndexedDBOptions<T>,
): options is IndexedDBOptionsWithDefaultValue<T> {
	return 'defaultValue' in options;
}

// ============================================================
// Main Function
// ============================================================

/**
 * Creates a reactive signal backed by IndexedDB.
 *
 * Returns an Angular `ResourceRef` that:
 * - Loads the initial value asynchronously from IndexedDB
 * - Provides `.set()` and `.update()` to update the value and persist it
 * - Syncs across browser tabs via `BroadcastChannel`
 * - Optionally encrypts data using AES-GCM with PBKDF2 key derivation
 * - Optionally chunks large data for better IndexedDB performance
 *
 * @example
 * ```ts
 * // Basic usage
 * const count = injectIndexedDB<number>('count', { defaultValue: 0 });
 * count.value(); // 0 initially, then loads from IDB
 * count.set(42); // updates signal + persists to IDB
 *
 * // With encryption
 * const secret = injectIndexedDB<SensitiveData>('secret', {
 *   defaultValue: null,
 *   encryption: { key: 'my-password' },
 * });
 *
 * // With chunking for large data
 * const data = injectIndexedDB<BigObject>('data', {
 *   defaultValue: {},
 *   chunking: { chunkSize: 50_000 },
 * });
 *
 * // With computed key
 * const userId = signal('user-1');
 * const prefs = injectIndexedDB<Prefs>(() => `prefs-${userId()}`, {
 *   defaultValue: defaultPrefs,
 * });
 * ```
 */
export const injectIndexedDB: {
	<T>(
		key: string,
		options: IndexedDBOptionsWithDefaultValue<T>,
	): ResourceRef<T>;
	<T>(
		key: string,
		options?: IndexedDBOptionsNoDefault<T>,
	): ResourceRef<T | undefined>;
	<T>(
		keyComputation: () => string,
		options: IndexedDBOptionsComputedWithDefaultValue<T>,
	): ResourceRef<T>;
	<T>(
		keyComputation: () => string,
		options?: IndexedDBOptionsComputedNoDefault<T>,
	): ResourceRef<T | undefined>;
} = <T>(
	keyOrComputation: string | (() => string),
	options: IndexedDBOptions<T> = {},
): ResourceRef<T | undefined> => {
	const dbName = options.dbName ?? 'ngxtension';
	const storeName = options.storeName ?? 'keyval';
	const stringify = isFunction(options.stringify)
		? options.stringify
		: JSON.stringify;
	const parse = isFunction(options.parse) ? options.parse : JSON.parse;
	const storageSync = options.storageSync ?? true;
	const clearOnKeyChange =
		'clearOnKeyChange' in options ? (options.clearOnKeyChange ?? false) : false;
	const defaultValue = isOptionsWithDefault(options)
		? options.defaultValue
		: undefined;

	return assertInjector(injectIndexedDB, options.injector, () => {
		const idbFactory = inject(NGXTENSION_INDEXED_DB);
		const destroyRef = inject(DestroyRef);

		const computedKey = computed(() =>
			typeof keyOrComputation === 'string'
				? keyOrComputation
				: keyOrComputation(),
		);

		let previousKey: string | null = null;

		// Initialize DB connection and encryption key
		const initPromise: Promise<StorageContext | null> = (async () => {
			if (!idbFactory) return null; // SSR — no IndexedDB
			const db = await openDB(idbFactory, dbName, storeName);

			let cryptoKey: CryptoKey | undefined;
			if (options.encryption) {
				const salt = new TextEncoder().encode(`${dbName}:${storeName}`);
				cryptoKey = await deriveEncryptionKey(
					options.encryption.key,
					salt,
					options.encryption.iterations ?? 100_000,
				);
			}

			return {
				db,
				storeName,
				cryptoKey,
				chunkSize: options.chunking
					? (options.chunking.chunkSize ?? 25_000)
					: undefined,
				stringify: stringify as (v: unknown) => string,
				parse: parse as (v: string) => unknown,
			};
		})();

		const resolvedDefault = getDefaultValue(defaultValue);

		// Create the Angular resource
		const loader = async ({
			request: key,
		}: {
			request: string;
			abortSignal: AbortSignal;
		}) => {
			try {
				const ctx = await initPromise;
				if (!ctx) return resolvedDefault;

				// Handle clearOnKeyChange
				if (clearOnKeyChange && previousKey !== null && previousKey !== key) {
					try {
						await deleteFromIDB(ctx, previousKey);
					} catch {
						/* ignore cleanup errors */
					}
				}
				previousKey = key;

				const stored = await readFromIDB<T>(ctx, key);
				return stored !== undefined ? stored : resolvedDefault;
			} catch {
				return resolvedDefault;
			}
		};

		const idbResource = (
			resolvedDefault !== undefined
				? resource({
						request: () => computedKey(),
						loader,
						defaultValue: resolvedDefault as T | undefined,
					})
				: resource({
						request: () => computedKey(),
						loader,
					})
		) as ResourceRef<T | undefined>;

		// BroadcastChannel for cross-tab sync
		let channel: BroadcastChannel | null = null;
		if (storageSync && typeof BroadcastChannel !== 'undefined') {
			try {
				channel = new BroadcastChannel(`ngxtension-idb:${dbName}:${storeName}`);
				channel.onmessage = (event: MessageEvent) => {
					if (event.data?.key === untracked(computedKey)) {
						idbResource.reload();
					}
				};
			} catch {
				/* BroadcastChannel not available */
			}
		}

		const notifyOtherTabs = (key: string) => {
			try {
				channel?.postMessage({ key });
			} catch {
				/* ignore */
			}
		};

		// Override set to persist to IDB
		const originalSet = idbResource.set.bind(idbResource);
		idbResource.set = (newValue: T | undefined) => {
			originalSet(newValue);

			const key = untracked(computedKey);
			initPromise
				.then(async (ctx) => {
					if (!ctx) return;
					if (newValue === undefined) {
						await deleteFromIDB(ctx, key);
					} else {
						await writeToIDB(ctx, key, newValue);
					}
					notifyOtherTabs(key);
				})
				.catch(() => {
					/* ignore write errors */
				});
		};

		// Override update to persist to IDB
		const originalUpdate = idbResource.update.bind(idbResource);
		idbResource.update = (
			updateFn: (value: T | undefined) => T | undefined,
		) => {
			originalUpdate(updateFn);

			const newValue = untracked(() => idbResource.value());
			const key = untracked(computedKey);
			initPromise
				.then(async (ctx) => {
					if (!ctx) return;
					if (newValue === undefined) {
						await deleteFromIDB(ctx, key);
					} else {
						await writeToIDB(ctx, key, newValue);
					}
					notifyOtherTabs(key);
				})
				.catch(() => {
					/* ignore write errors */
				});
		};

		// Cleanup
		destroyRef.onDestroy(() => {
			if (channel) {
				channel.close();
				channel = null;
			}
			idbResource.destroy();
		});

		return idbResource;
	});
};
