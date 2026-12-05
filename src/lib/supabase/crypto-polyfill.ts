/**
 * Polyfill for WebCrypto `crypto.subtle.digest('SHA-256', ...)` in insecure contexts.
 *
 * Modern browsers restrict `window.crypto.subtle` to Secure Contexts (HTTPS, localhost).
 * When accessing development servers over local LAN IP addresses (e.g. http://192.168.1.4:3000),
 * `window.crypto.subtle` is undefined. This causes Supabase Auth PKCE to warn and downgrade
 * code challenges to 'plain'.
 *
 * This polyfill provides a pure JavaScript SHA-256 implementation conforming to the
 * `crypto.subtle.digest` API so PKCE code challenge works cleanly with SHA-256 without warnings.
 */

function sha256(buffer: Uint8Array): ArrayBuffer {
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];

  const H = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ];

  const l = buffer.length;
  const bitLen = l * 8;
  const newLen = ((l + 9 + 63) >> 6) << 6;
  const bytes = new Uint8Array(newLen);
  bytes.set(buffer);
  bytes[l] = 0x80;
  const view = new DataView(bytes.buffer);
  view.setUint32(newLen - 4, bitLen, false);

  const w = new Uint32Array(64);
  for (let i = 0; i < newLen; i += 64) {
    for (let t = 0; t < 16; t++) {
      w[t] = view.getUint32(i + t * 4, false);
    }
    for (let t = 16; t < 64; t++) {
      const s0 =
        ((w[t - 15] >>> 7) | (w[t - 15] << 25)) ^
        ((w[t - 15] >>> 18) | (w[t - 15] << 14)) ^
        (w[t - 15] >>> 3);
      const s1 =
        ((w[t - 2] >>> 17) | (w[t - 2] << 15)) ^
        ((w[t - 2] >>> 19) | (w[t - 2] << 13)) ^
        (w[t - 2] >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
    }

    let [a, b, c, d, e, f, g, h] = H;
    for (let t = 0; t < 64; t++) {
      const S1 =
        ((e >>> 6) | (e << 26)) ^
        ((e >>> 11) | (e << 21)) ^
        ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[t] + w[t]) >>> 0;
      const S0 =
        ((a >>> 2) | (a << 30)) ^
        ((a >>> 13) | (a << 19)) ^
        ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    H[0] = (H[0] + a) >>> 0;
    H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0;
    H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0;
    H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0;
    H[7] = (H[7] + h) >>> 0;
  }

  const result = new ArrayBuffer(32);
  const outView = new DataView(result);
  for (let i = 0; i < 8; i++) {
    outView.setUint32(i * 4, H[i], false);
  }
  return result;
}

export function ensureWebCryptoPolyfill(): void {
  if (typeof window === "undefined") return;

  const cryptoObj = window.crypto || ({} as Crypto);

  if (!cryptoObj.subtle) {
    const subtlePolyfill = {
      digest: async function (
        algorithm: string | { name: string },
        data: BufferSource
      ): Promise<ArrayBuffer> {
        const algoName = (typeof algorithm === "string" ? algorithm : algorithm?.name)?.toUpperCase();
        if (algoName !== "SHA-256") {
          throw new Error(`Unsupported digest algorithm: ${algoName}`);
        }
        const bytes =
          data instanceof Uint8Array
            ? data
            : new Uint8Array("buffer" in data ? (data as ArrayBufferView).buffer : (data as ArrayBuffer));
        return sha256(bytes);
      },
    };

    try {
      Object.defineProperty(cryptoObj, "subtle", {
        value: subtlePolyfill,
        configurable: true,
        writable: true,
      });
    } catch {
      try {
        const proxy = new Proxy(cryptoObj, {
          get(target, prop, receiver) {
            if (prop === "subtle") return subtlePolyfill;
            const val = Reflect.get(target, prop, receiver);
            return typeof val === "function" ? val.bind(target) : val;
          },
        });
        Object.defineProperty(window, "crypto", {
          value: proxy,
          configurable: true,
          writable: true,
        });
      } catch {
        // Fallback silently if environment strictly disallows redefinition
      }
    }
  }
}
