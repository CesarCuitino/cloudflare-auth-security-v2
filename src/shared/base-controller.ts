import { DomainError } from '@/shared/domain/shared.domain-error';

export abstract class BaseController {
  /**
   * handleControllerError
   */
  protected async handleControllerError(error: unknown, defaultMessage: string) {
    if (error instanceof DomainError) {
      return {
        success: false,
        error: {
          code: error.code,
          message: error.message,
        },
      };
    }

    // Manejo de errores genérico
    return {
      success: false,
      error: {
        code: 'INTERNAL_SERVER_ERROR',
        message: defaultMessage,
      },
    };
  }
}
