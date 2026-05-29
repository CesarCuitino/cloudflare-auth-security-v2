/**
 * Service to handle password hashing and comparison.
 * Implementación compatible con Cloudflare Workers y Web Crypto API.
 */

export interface IPasswordService {
  hash(password: string): Promise<string>;
  compare(password: string, hash: string): Promise<boolean>;
  generateRandomPassword(length?: number): string;
  isValidPassword(password: string): boolean;
}

export class PasswordService implements IPasswordService {
  private readonly saltLength = 16; // bytes
  private readonly iterations = 100_000;
  private readonly keyLength = 64; // bytes
  private readonly digest = 'SHA-512';

  /**
   * Genera un hash seguro usando PBKDF2 vía Web Crypto API.
   * Formato: iterations:salt:hash
   */
  async hash(password: string): Promise<string> {
    // Generar salt aleatorio
    const saltArray = new Uint8Array(this.saltLength);
    crypto.getRandomValues(saltArray);
    const salt = Array.from(saltArray)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');

    // Derivar clave usando PBKDF2
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      enc.encode(password),
      { name: 'PBKDF2' },
      false,
      ['deriveBits'],
    );
    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: enc.encode(salt),
        iterations: this.iterations,
        hash: this.digest,
      },
      keyMaterial,
      this.keyLength * 8,
    );
    const hashHex = Array.from(new Uint8Array(derivedBits))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    return `${this.iterations}:${salt}:${hashHex}`;
  }

  /**
   * Compara un password plano con un hash almacenado.
   */
  async compare(password: string, storedHash: string): Promise<boolean> {
    const [iterationsStr, salt, key] = storedHash.split(':');
    const iterations = parseInt(iterationsStr, 10);
    if (!salt || !key || isNaN(iterations)) return false;

    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      enc.encode(password),
      { name: 'PBKDF2' },
      false,
      ['deriveBits'],
    );
    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: enc.encode(salt),
        iterations,
        hash: this.digest,
      },
      keyMaterial,
      (key.length / 2) * 8, // cada byte = 2 chars hex
    );
    const derivedHex = Array.from(new Uint8Array(derivedBits))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    // Comparación segura (constante en tiempo)
    return this.timingSafeEqual(key, derivedHex);
  }

  /**
   * Comparación segura de strings (constante en tiempo).
   */
  private timingSafeEqual(a: string, b: string): boolean {
    if (a.length !== b.length) return false;
    let result = 0;
    for (let i = 0; i < a.length; i++) {
      result |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return result === 0;
  }

  generateRandomPassword(length = 10): string {
    const charset = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+';
    let password = '';
    const array = new Uint8Array(length);
    crypto.getRandomValues(array);
    for (let i = 0; i < length; i++) {
      password += charset[array[i] % charset.length];
    }
    return password;
  }

  isValidPassword(password: string): boolean {
    // Implementar lógica de validación de contraseña según las reglas del negocio
    return password.length >= 8; // Ejemplo simple: al menos 8 caracteres
  }
}
