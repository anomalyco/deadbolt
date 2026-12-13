// The vault's files in IndexedDB (crates/ext-core's files.rs): chunks keyed
// [path, offset], read whole when the vault worker starts and written one
// batch per transaction, so a batch lands whole or not at all. Only sealed
// bytes ever reach here.

export const DB_NAME = "deadbolt-vault"
const STORE = "chunks"

export type Chunk = [path: string, at: number, bytes: Uint8Array]
export type Op = ["put", string, number, Uint8Array] | ["drop", string, number] | ["remove", string]

function done(request: IDBRequest | IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    if (request instanceof IDBTransaction) {
      request.oncomplete = () => resolve()
      request.onabort = request.onerror = () => reject(request.error ?? new Error("IndexedDB transaction failed"))
    } else {
      request.onsuccess = () => resolve()
      request.onerror = () => reject(request.error)
    }
  })
}

export function openStore(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(DB_NAME, 1)
    open.onupgradeneeded = () => open.result.createObjectStore(STORE)
    open.onsuccess = () => resolve(open.result)
    open.onerror = () => reject(open.error)
    open.onblocked = () => reject(new Error("IndexedDB is held by another copy of Deadbolt"))
  })
}

export function readChunks(db: IDBDatabase): Promise<Chunk[]> {
  return new Promise((resolve, reject) => {
    const chunks: Chunk[] = []
    const cursor = db.transaction(STORE, "readonly").objectStore(STORE).openCursor()
    cursor.onsuccess = () => {
      const at = cursor.result
      if (!at) return resolve(chunks)
      const [path, offset] = at.key as [string, number]
      chunks.push([path, offset, new Uint8Array(at.value as ArrayBuffer)])
      at.continue()
    }
    cursor.onerror = () => reject(cursor.error)
  })
}

/** Writes one batch in one transaction, and resolves once it has committed to disk. */
export async function persist(db: IDBDatabase, ops: Op[]): Promise<void> {
  const tx = db.transaction(STORE, "readwrite", { durability: "strict" })
  const store = tx.objectStore(STORE)
  for (const op of ops) {
    if (op[0] === "put") store.put(op[3].slice().buffer, [op[1], op[2]])
    else if (op[0] === "drop") store.delete([op[1], op[2]])
    else store.delete(IDBKeyRange.bound([op[1], 0], [op[1], Infinity]))
  }
  await done(tx)
}
