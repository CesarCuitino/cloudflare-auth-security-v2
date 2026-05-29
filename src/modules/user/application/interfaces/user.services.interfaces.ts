/**
 * 🔐 USER SERVICES INTERFACES
 * Interfaces para servicios
 */

/**
 * Interfaz para el servicio de contraseñas
 */

/**
 * Interfaz para el servicio de logging
 */
export interface ILogger {
  /**
   * Registra un mensaje de debug
   */
  debug(message: string, context?: Record<string, any>): void;

  /**
   * Registra un mensaje informativo
   */
  info(message: string, context?: Record<string, any>): void;

  /**
   * Registra un mensaje de advertencia
   */
  warn(message: string, context?: Record<string, any>): void;

  /**
   * Registra un mensaje de error
   */
  error(message: string, error?: Error, context?: Record<string, any>): void;
}
