/** Serialize lookups, but retain only the latest focus request while waiting.
 * Never replay a pick. Edits carry only a flag, not the contents of a field. */
export class LatestIntent<T> {
  private revision = 0
  private pending?: { target: T; edited: boolean; run: () => Promise<void> }
  private busy = false

  cancel() {
    this.revision++
    this.pending = undefined
  }

  edit(target: T, filterable: boolean) {
    if (this.pending?.target !== target) return
    if (filterable) this.pending.edited = true
    else this.cancel()
  }

  request(target: T, explicit: boolean, run: (current: () => boolean, edited: () => boolean) => Promise<void>) {
    if (this.pending?.target === target && !explicit) return
    const revision = ++this.revision
    const current = () => this.revision === revision
    const edited = this.pending?.target === target && this.pending.edited
    this.pending = { target, edited, run: () => run(current, () => current() && !!this.pending?.edited) }
    if (!this.busy) void this.drain()
  }

  private async drain() {
    this.busy = true
    try {
      while (this.pending) {
        const request = this.pending
        try {
          await request.run()
        } finally {
          if (this.pending === request) this.pending = undefined
        }
      }
    } finally {
      this.busy = false
      if (this.pending) void this.drain()
    }
  }
}
