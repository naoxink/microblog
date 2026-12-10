// Cifrado de posts: AES-256-GCM con clave derivada por PBKDF2-SHA256.
// Formato: enc:v1:<iteraciones>:<sal b64>:<iv b64>:<datos b64>
;(() => {
  const PREFIX = 'enc:v1:'
  const ITER = 600000
  const MAX_ITER = 5000000 // tope para no bloquear el navegador con un valor manipulado
  const enc = new TextEncoder()
  const dec = new TextDecoder()

  const toB64 = (buf) => {
    const u = new Uint8Array(buf)
    let s = ''
    for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000))
    return btoa(s)
  }
  const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0))

  async function deriveKey(pass, salt, iterations) {
    const base = await crypto.subtle.importKey(
      'raw', enc.encode(pass.normalize('NFC')), 'PBKDF2', false, ['deriveKey']
    )
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    )
  }

  const isEncrypted = (text) => typeof text === 'string' && text.startsWith(PREFIX)

  async function encrypt(plain, pass) {
    const salt = crypto.getRandomValues(new Uint8Array(16))
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const key = await deriveKey(pass, salt, ITER)
    // La cabecera se autentica como dato adicional: si alguien la toca, falla el descifrado
    const aad = enc.encode(PREFIX + ITER)
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, enc.encode(plain))
    return `${PREFIX}${ITER}:${toB64(salt)}:${toB64(iv)}:${toB64(ct)}`
  }

  // Lanza Error('bad-key') si la clave es incorrecta y Error('format') si el texto está mal formado
  async function decrypt(text, pass) {
    const parts = text.slice(PREFIX.length).split(':')
    if (parts.length !== 4) throw new Error('format')
    const iterations = Number(parts[0])
    if (!Number.isInteger(iterations) || iterations < 1 || iterations > MAX_ITER) throw new Error('format')

    let salt, iv, ct
    try { salt = fromB64(parts[1]); iv = fromB64(parts[2]); ct = fromB64(parts[3]) }
    catch { throw new Error('format') }

    const key = await deriveKey(pass, salt, iterations)
    try {
      const buf = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv, additionalData: enc.encode(PREFIX + iterations) }, key, ct
      )
      return dec.decode(buf)
    } catch {
      throw new Error('bad-key')
    }
  }

  window.mbCrypto = { isEncrypted, encrypt, decrypt }
})()