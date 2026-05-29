/**
 * RateLimitService
 * Servicio global para gestión de rate limiting en memoria
 * Permite conteo, bloqueo y limpieza periódica
 */

type RateLimitRecord = {
  count: number;
  resetTime: number;
};

export class RateLimitService {
  // Almacén global en memoria (solo para desarrollo/testing)
  private static store: Map<string, RateLimitRecord> = new Map();

  /**
   * Verifica y actualiza el estado de rate limiting para una clave (IP + endpoint)
   */
  static check(
    key: string,
    options: { windowMs: number; maxRequests: number },
  ): {
    blocked: boolean;
    record: RateLimitRecord;
    retryAfter: number;
  } {
    const now = Date.now();
    let record = RateLimitService.store.get(key);
    if (!record || now > record.resetTime) {
      record = {
        count: 1,
        resetTime: now + options.windowMs,
      };
      RateLimitService.store.set(key, record);
      return { blocked: false, record, retryAfter: 0 };
    }
    record.count++;
    RateLimitService.store.set(key, record);
    const blocked = record.count > options.maxRequests;
    const retryAfter = Math.ceil((record.resetTime - now) / 1000);
    return { blocked, record, retryAfter };
  }

  /**
   * Limpia registros expirados del store (evita memory leaks en desarrollo)
   */
  static cleanup() {
    const now = Date.now();
    for (const [key, record] of RateLimitService.store.entries()) {
      if (now > record.resetTime) {
        RateLimitService.store.delete(key);
      }
    }
  }

  /**
   * Permite obtener el estado actual para debugging o métricas
   */
  static getStore() {
    return RateLimitService.store;
  }
}
