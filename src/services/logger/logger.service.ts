import pino, { Logger as PinoLogger } from 'pino';

export interface ILogger {
  debug(message: string, context?: Record<string, any>): void;
  info(message: string, context?: Record<string, any>): void;
  warn(message: string, context?: Record<string, any>): void;
  error(message: string, error?: Error, context?: Record<string, any>): void;
}

/**
 * Implementación de ILogger usando pino
 * Permite desacoplar la infraestructura del logger y facilita el testing
 */
export class LoggerService implements ILogger {
  private readonly logger: PinoLogger;

  constructor(options?: pino.LoggerOptions) {
    this.logger = pino(options);
  }

  debug(message: string, context?: Record<string, any>): void {
    this.logger.debug({ ...context }, message);
  }

  info(message: string, context?: Record<string, any>): void {
    this.logger.info({ ...context }, message);
  }

  warn(message: string, context?: Record<string, any>): void {
    this.logger.warn({ ...context }, message);
  }

  error(message: string, error?: Error, context?: Record<string, any>): void {
    this.logger.error({ ...context, error: error?.message, stack: error?.stack }, message);
  }
}
