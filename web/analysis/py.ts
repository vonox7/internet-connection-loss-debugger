// Small numeric helpers that behave like the Python the analysis was ported from (netdiag.py):
// statistics.median, pstdev, floor modulo, round-half-even, lgamma and the number formats.
// The golden tests compare the two analyses, so the details matter.

/** statistics.median: the middle value, or the mean of the two middle ones. Sorts a copy. */
export function median(xs: ArrayLike<number>): number {
  const n = xs.length;
  if (!n) throw new Error("median of nothing");
  const s = Float64Array.from(xs as ArrayLike<number>).sort();
  return n % 2 ? s[n >> 1]! : (s[n / 2 - 1]! + s[n / 2]!) / 2;
}

/** The median of buf[0..n) without sorting all of it (quickselect; changes the order in buf). */
export function medianInPlace(buf: Float64Array, n: number): number {
  const k = n >> 1;
  select(buf, 0, n - 1, k);
  if (n % 2) return buf[k]!;
  let lo = -Infinity;
  for (let i = 0; i < k; i++) if (buf[i]! > lo) lo = buf[i]!;
  return (lo + buf[k]!) / 2;
}

function select(a: Float64Array, l: number, r: number, k: number): void {
  while (r > l) {
    const pivot = a[(l + r) >> 1]!;
    let i = l, j = r;
    while (i <= j) {
      while (a[i]! < pivot) i++;
      while (a[j]! > pivot) j--;
      if (i <= j) {
        const x = a[i]!; a[i] = a[j]!; a[j] = x;
        i++; j--;
      }
    }
    if (k <= j) r = j;
    else if (k >= i) l = i;
    else return;
  }
}

/** A sum with little rounding error (Neumaier), close to Python's exact statistics.mean. */
export function fsum(xs: Iterable<number>): number {
  let s = 0, c = 0;
  for (const x of xs) {
    const t = s + x;
    c += Math.abs(s) >= Math.abs(x) ? s - t + x : x - t + s;
    s = t;
  }
  return s + c;
}

export function mean(xs: number[]): number {
  return fsum(xs) / xs.length;
}

/** statistics.pstdev */
export function pstdev(xs: number[]): number {
  const m = mean(xs);
  return Math.sqrt(fsum(xs.map((x) => (x - m) ** 2)) / xs.length);
}

/** Python's a % b: the sign of b */
export function mod(a: number, b: number): number {
  const r = a % b;
  return r !== 0 && (r < 0) !== (b < 0) ? r + b : r;
}

/** f"{x:.{d}f}": the exact binary value rounded, an exact half to even (JavaScript's
 *  toFixed rounds exact halves up). */
export function fixed(x: number, d: number): string {
  const s = x.toFixed(d);
  if (!Number.isFinite(x) || Math.abs(x) >= 1e15) return s;
  // the exact decimal expansion: a double between 1e-6 and 1e15 has at most ~70 decimals
  const exact = x.toFixed(Math.min(100, d + 70));
  const rest = exact.slice(exact.indexOf(".") + 1 + d);
  if (!/^50*$/.test(rest)) return s;
  // an exact half: toFixed rounded away from zero; Python keeps the even digit
  const down = (x < 0 ? "-" : "") + exact.slice(x < 0 ? 1 : 0, exact.indexOf(".") + (d ? 1 + d : 0));
  const lastDigit = Number(down.replace(/[.-]/g, "").slice(-1));
  return lastDigit % 2 === 0 ? (down === "-0" ? "-0" : down) : s;
}

/** Python's round(x, d): ties to even, on the exact binary value */
export function pyRound(x: number, d = 0): number {
  if (d === 0) {
    // x - floor(x) is exact for a double, so a half here is an exact half
    const f = Math.floor(x);
    const r = x - f;
    return r > 0.5 || (r === 0.5 && f % 2 !== 0) ? f + 1 : f;
  }
  return Number(fixed(x, d));
}

/** f"{x:+.{d}f}" */
export function signed(x: number, d: number): string {
  const s = fixed(x, d);
  return s.startsWith("-") ? s : `+${s}`;
}

/** f"{x:g}" for the rates people type (30, 2.5) */
export function g(x: number): string {
  return String(Number(x.toPrecision(6)));
}

const LN_SQRT_2PI = 0.9189385332046728;

/** math.lgamma for x > 0: Stirling's series after shifting x up (accurate to ~1e-15). */
export function lgamma(x: number): number {
  if (x === 1 || x === 2) return 0;
  let shift = 0;
  while (x < 15) {
    shift += Math.log(x);
    x += 1;
  }
  const x2 = x * x;
  const series = 1 / (12 * x) - 1 / (360 * x * x2) + 1 / (1260 * x * x2 * x2) - 1 / (1680 * x * x2 * x2 * x2);
  return (x - 0.5) * Math.log(x) - x + LN_SQRT_2PI + series - shift;
}

/** P(X >= k) for X ~ Binomial(n, p): binom_tail() in netdiag.py. */
export function binomTail(n: number, k: number, p: number): number {
  if (k <= 0) return 1;
  if (p <= 0) return 0;
  if (p >= 1) return 1;
  if (k <= n * p) return 1;
  const lp = Math.log(p), lq = Math.log1p(-p);
  const first = lgamma(n + 1) - lgamma(k + 1) - lgamma(n - k + 1) + k * lp + (n - k) * lq;
  // above the mean the terms only shrink: add them up, each from the one before, until they
  // no longer matter
  let total = 0, x = 0;
  for (let i = k; i <= n; i++) {
    total += Math.exp(x);
    if (x < -40) break;
    x += Math.log((n - i) / (i + 1)) + lp - lq;
  }
  return Math.min(1, Math.exp(first) * total);
}

/** differs() in netdiag.py: are a of n and b of m clearly different shares (|z| > 3)? */
export function differs(a: number, n: number, b: number, m: number): boolean {
  if (!n || !m) return false;
  const p = (a + b) / (n + m);
  if (p === 0 || p === 1) return false;
  return Math.abs(a / n - b / m) / Math.sqrt(p * (1 - p) * (1 / n + 1 / m)) > 3;
}

/** First index with xs[i] >= x (bisect_left). */
export function bisectLeft(xs: ArrayLike<number>, x: number, lo = 0, hi = xs.length): number {
  while (lo < hi) {
    const m = (lo + hi) >> 1;
    if (xs[m]! < x) lo = m + 1;
    else hi = m;
  }
  return lo;
}

const pad = (n: number) => String(n).padStart(2, "0");

/** time.strftime("%H:%M:%S") in local time */
export function hms(t: number): string {
  const d = new Date(t * 1000);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** time.strftime("%H:%M") */
export function hm(t: number): string {
  return hms(t).slice(0, 5);
}

/** clock() in netdiag.py: 21:45:03.2 */
export function clock(t: number, decimals = 1): string {
  const f = 10 ** decimals;
  return `${hms(t)}.${String(Math.trunc(t * f) % f).padStart(decimals, "0")}`;
}
