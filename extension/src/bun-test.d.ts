declare module "bun:test" {
  export function describe(name: string, fn: () => void): void;
  export function test(name: string, fn: () => void | Promise<void>): void;
  export function it(name: string, fn: () => void | Promise<void>): void;
  export function beforeAll(fn: () => void | Promise<void>): void;
  export function afterAll(fn: () => void | Promise<void>): void;
  export function beforeEach(fn: () => void | Promise<void>): void;
  export function afterEach(fn: () => void | Promise<void>): void;

  interface Matchers<T> {
    toBe(expected: unknown): void;
    toEqual(expected: unknown): void;
    toMatchObject(expected: Record<string, unknown>): void;
    toContain(expected: unknown): void;
    toHaveLength(len: number): void;
    toBeGreaterThan(n: number): void;
    toBeGreaterThanOrEqual(n: number): void;
    toBeLessThan(n: number): void;
    toBeLessThanOrEqual(n: number): void;
    toBeDefined(): void;
    toBeUndefined(): void;
    toBeNull(): void;
    toBeTruthy(): void;
    toBeFalsy(): void;
    toMatch(re: RegExp | string): void;
    toThrow(expected?: string | RegExp): void;
    not: Matchers<T>;
    resolves: { [K in keyof Matchers<T>]: Matchers<T>[K] extends (...a: infer A) => unknown ? (...a: A) => Promise<void> : never };
    rejects: { [K in keyof Matchers<T>]: Matchers<T>[K] extends (...a: infer A) => unknown ? (...a: A) => Promise<void> : never };
  }
  export function expect<T = unknown>(actual: T): Matchers<T>;
}

declare module "node:path" {
  export function resolve(...paths: string[]): string;
  export function join(...paths: string[]): string;
}

interface BunFileLike {
  arrayBuffer(): Promise<ArrayBuffer>;
  text(): Promise<string>;
  json<T = unknown>(): Promise<T>;
}

declare const Bun: {
  file(path: string): BunFileLike;
  sleep(ms: number): Promise<void>;
};

interface ImportMeta {
  dir: string;
}