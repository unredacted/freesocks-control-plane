/**
 * A software WebAuthn authenticator for tests: real keys from Web Crypto, real
 * CBOR from @simplewebauthn/server's helpers, so FCP's ceremonies verify it with
 * the same library code a browser authenticator goes through. Nothing here uses
 * a Node built-in, so it runs in the edge-runtime test environment like the
 * passkey actions themselves run in Convex's V8 isolate.
 *
 * Registration produces a `none` attestation (what FCP asks for); assertions
 * sign `authenticatorData || SHA-256(clientDataJSON)` and bump the signature
 * counter by one each time. ECDSA signatures are DER-encoded, as authenticators
 * send them (Web Crypto returns raw r||s).
 */
import { isoBase64URL, isoCBOR } from '@simplewebauthn/server/helpers';
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';

export type SoftAlg = 'ES256' | 'RS256' | 'EdDSA';

/** COSE algorithm ids (RFC 9053 / IANA). */
export const COSE_ALG: Record<SoftAlg, number> = { ES256: -7, RS256: -257, EdDSA: -8 };

/** Bytes backed by a plain ArrayBuffer (what Web Crypto and the iso helpers take). */
type Bytes = Uint8Array<ArrayBuffer>;

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;

function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

async function sha256(bytes: Bytes): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

function u32be(n: number): Bytes {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n);
  return out;
}

/** One DER INTEGER from an unsigned big-endian value. */
function derInteger(raw: Uint8Array): Bytes {
  let i = 0;
  while (i < raw.length - 1 && raw[i] === 0) i++;
  let v: Uint8Array = raw.slice(i);
  if (v[0]! & 0x80) v = concat(new Uint8Array([0]), v);
  return concat(new Uint8Array([0x02, v.length]), v);
}

/** Raw r||s (P1363) → the DER SEQUENCE WebAuthn carries for ECDSA. */
export function ecdsaRawToDer(raw: Uint8Array): Bytes {
  const half = raw.length / 2;
  const body = concat(derInteger(raw.slice(0, half)), derInteger(raw.slice(half)));
  return concat(new Uint8Array([0x30, body.length]), body);
}

const KEYGEN: Record<SoftAlg, RsaHashedKeyGenParams | EcKeyGenParams | { name: 'Ed25519' }> = {
  ES256: { name: 'ECDSA', namedCurve: 'P-256' },
  RS256: {
    name: 'RSASSA-PKCS1-v1_5',
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: 'SHA-256',
  },
  EdDSA: { name: 'Ed25519' },
};

async function coseKey(alg: SoftAlg, publicKey: CryptoKey): Promise<Bytes> {
  const jwk = await crypto.subtle.exportKey('jwk', publicKey);
  const b = (s: string | undefined) => isoBase64URL.toBuffer(s!);
  const map = new Map<number, number | Uint8Array>();
  if (alg === 'ES256') {
    map.set(1, 2); // kty EC2
    map.set(3, COSE_ALG.ES256);
    map.set(-1, 1); // crv P-256
    map.set(-2, b(jwk.x));
    map.set(-3, b(jwk.y));
  } else if (alg === 'RS256') {
    map.set(1, 3); // kty RSA
    map.set(3, COSE_ALG.RS256);
    map.set(-1, b(jwk.n));
    map.set(-2, b(jwk.e));
  } else {
    map.set(1, 1); // kty OKP
    map.set(3, COSE_ALG.EdDSA);
    map.set(-1, 6); // crv Ed25519
    map.set(-2, b(jwk.x));
  }
  return new Uint8Array(isoCBOR.encode(map));
}

async function sign(alg: SoftAlg, key: CryptoKey, data: Bytes): Promise<Bytes> {
  if (alg === 'ES256') {
    const raw = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, data);
    return ecdsaRawToDer(new Uint8Array(raw));
  }
  const params = alg === 'RS256' ? { name: 'RSASSA-PKCS1-v1_5' } : { name: 'Ed25519' };
  return new Uint8Array(await crypto.subtle.sign(params, key, data));
}

export interface SoftAuthenticator {
  readonly alg: SoftAlg;
  /** base64url credential id. */
  readonly credentialId: string;
  /** The COSE public key as FCP stores it (standard base64). */
  readonly cosePublicKeyBase64: string;
  /** The signature counter the next assertion will carry. */
  readonly nextCounter: number;
  register(
    options: PublicKeyCredentialCreationOptionsJSON,
    origin: string,
  ): Promise<RegistrationResponseJSON>;
  /**
   * Assert over `challenge` (the value the RP expects in clientDataJSON; for FCP
   * that is the PoP-bound passkeyChallenge, not the stored nonce).
   */
  assert(challenge: string, rpId: string, origin: string): Promise<AuthenticationResponseJSON>;
}

export async function createSoftAuthenticator(alg: SoftAlg): Promise<SoftAuthenticator> {
  const pair = (await crypto.subtle.generateKey(KEYGEN[alg], true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const rawId = crypto.getRandomValues(new Uint8Array(32));
  const credentialId = isoBase64URL.fromBuffer(rawId);
  const cose = await coseKey(alg, pair.publicKey);
  let counter = 0;

  const clientData = (type: string, challenge: string, origin: string) =>
    new TextEncoder().encode(JSON.stringify({ type, challenge, origin, crossOrigin: false }));

  return {
    alg,
    credentialId,
    cosePublicKeyBase64: isoBase64URL.fromBuffer(cose, 'base64'),
    get nextCounter() {
      return counter + 1;
    },

    async register(options, origin) {
      const authData = concat(
        await sha256(new TextEncoder().encode(options.rp.id!)),
        new Uint8Array([FLAG_UP | FLAG_UV | FLAG_AT]),
        u32be(counter),
        new Uint8Array(16), // AAGUID: all zero, like most `none` attestations
        new Uint8Array([rawId.length >> 8, rawId.length & 0xff]),
        rawId,
        cose,
      );
      const attestationObject = new Uint8Array(
        isoCBOR.encode(
          new Map<string, unknown>([
            ['fmt', 'none'],
            ['attStmt', new Map()],
            ['authData', authData],
          ]) as Parameters<typeof isoCBOR.encode>[0],
        ),
      );
      return {
        id: credentialId,
        rawId: credentialId,
        type: 'public-key',
        clientExtensionResults: {},
        authenticatorAttachment: 'platform',
        response: {
          clientDataJSON: isoBase64URL.fromBuffer(
            clientData('webauthn.create', options.challenge, origin),
          ),
          attestationObject: isoBase64URL.fromBuffer(attestationObject),
          transports: ['internal'],
        },
      };
    },

    async assert(challenge, rpId, origin) {
      counter += 1;
      const authData = concat(
        await sha256(new TextEncoder().encode(rpId)),
        new Uint8Array([FLAG_UP | FLAG_UV]),
        u32be(counter),
      );
      const clientDataJSON = clientData('webauthn.get', challenge, origin);
      const signature = await sign(
        alg,
        pair.privateKey,
        concat(authData, await sha256(clientDataJSON)),
      );
      return {
        id: credentialId,
        rawId: credentialId,
        type: 'public-key',
        clientExtensionResults: {},
        authenticatorAttachment: 'platform',
        response: {
          authenticatorData: isoBase64URL.fromBuffer(authData),
          clientDataJSON: isoBase64URL.fromBuffer(clientDataJSON),
          signature: isoBase64URL.fromBuffer(signature),
        },
      };
    },
  };
}

/** A copy of `response` with one signature byte flipped. */
export function tamperSignature(response: AuthenticationResponseJSON): AuthenticationResponseJSON {
  const sig = new Uint8Array(isoBase64URL.toBuffer(response.response.signature));
  sig[sig.length - 1] ^= 0x01;
  return {
    ...response,
    response: { ...response.response, signature: isoBase64URL.fromBuffer(sig) },
  };
}
