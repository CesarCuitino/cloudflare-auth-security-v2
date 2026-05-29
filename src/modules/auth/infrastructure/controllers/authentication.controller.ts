/**
 * 🔐 AUTHENTICATION CONTROLLER
 * Maneja login, logout y refresh token
 * Responsabilidad única: Authentication flow
 */

import { AuthUseCases } from '@/modules/auth/application/auth.use-cases';
import { BaseController } from '@/shared/base-controller';
import {
  RegisterRequestDto,
  RegisterResponseDto,
  VerifyEmailRequestDto,
  VerifyEmailResponseDto,
  LoginRequestDto,
  LoginResponseDto,
  LogoutRequestDto,
  ResetPasswordConfirmRequestDto,
  ResetPasswordConfirmResponseDto,
  ResetPasswordInitiateRequestDto,
  ResetPasswordInitiateResponseDto,
} from '@/modules/auth/application/dtos';
import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';

export class AuthenticationController extends BaseController {
  constructor(private authUseCases: AuthUseCases) {
    super();
  }

  async register(request: RegisterRequestDto): Promise<RegisterResponseDto> {
    try {
      const result = await this.authUseCases.register(request);
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, { method: 'register', error });
    }
  }

  async verifyEmail(request: VerifyEmailRequestDto): Promise<VerifyEmailResponseDto> {
    try {
      const result = await this.authUseCases.verifyEmail(request);
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, { method: 'verifyEmail', error });
    }
  }
  /**
   * 🔑 LOGIN
   * Autentica a un usuario con email y contraseña
   */
  async login(request: LoginRequestDto): Promise<LoginResponseDto> {
    try {
      const result = await this.authUseCases.login(request);
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, { method: 'login', error });
    }
  }

  /**
   * 🚪 LOGOUT
   * Cierra sesión invalidando el refresh token
   */
  async logout(request: LogoutRequestDto) {
    try {
      await this.authUseCases.logout(request);
      return request;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, { method: 'logout', error });
    }
  }

  async resetPasswordInitiate(
    request: ResetPasswordInitiateRequestDto,
  ): Promise<ResetPasswordInitiateResponseDto> {
    try {
      const result = await this.authUseCases.resetPasswordInitiate(request);
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, {
        method: 'resetPasswordInitiate',
        error,
      });
    }
  }

  async resetPasswordConfirm(
    request: ResetPasswordConfirmRequestDto,
  ): Promise<ResetPasswordConfirmResponseDto> {
    try {
      const result = await this.authUseCases.resetPasswordConfirm(request);
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw DomainError.create(ERROR_CODES.INTERNAL_ERROR, {
        method: 'resetPasswordConfirm',
        error,
      });
    }
  }
}
