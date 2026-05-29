/**
 * 📦 AUTH USE CASES - SERVICE AGGREGATOR PATTERN
 *
 * 🎯 PROPÓSITO:
 * Este archivo implementa un punto único de entrada para todos los casos de uso
 * relacionados con autenticación, siguiendo el patrón Service Aggregator.
 *
 * 🏗️ ARQUITECTURA:
 * - Clean Architecture con casos de uso individuales
 * - Inyección de dependencias manual
 * - Simplifica la integración con controladores
 *
 * 📋 FUNCIONALIDAD:
 * - Centraliza la inicialización de casos de uso
 * - Proporciona métodos públicos para interactuar con los casos de uso
 * - Re-exporta casos de uso individuales para pruebas o uso directo
 */

import { AuthUseCaseFactory, IAuthUseCaseDependencies } from './use-cases/auth.use-case.factory';
import type {
  LoginRequestDto,
  LoginResponseDto,
  RegisterRequestDto,
  RegisterResponseDto,
  LogoutRequestDto,
  VerifyEmailRequestDto,
  VerifyEmailResponseDto,
  ResetPasswordInitiateRequestDto,
  ResetPasswordInitiateResponseDto,
  ResetPasswordConfirmRequestDto,
  ResetPasswordConfirmResponseDto,
} from './dtos';

export class AuthUseCases {
  private factory: AuthUseCaseFactory;

  constructor(dependencies: IAuthUseCaseDependencies) {
    this.factory = new AuthUseCaseFactory(dependencies);
  }

  async register(request: RegisterRequestDto): Promise<RegisterResponseDto> {
    return this.factory.createRegisterUseCase().execute(request);
  }

  async resetPasswordInitiate(
    request: ResetPasswordInitiateRequestDto,
  ): Promise<ResetPasswordInitiateResponseDto> {
    return this.factory.createResetPasswordInitiateUseCase().execute(request);
  }

  async resetPasswordConfirm(
    request: ResetPasswordConfirmRequestDto,
  ): Promise<ResetPasswordConfirmResponseDto> {
    return this.factory.createResetPasswordConfirmUseCase().execute(request);
  }

  async login(request: LoginRequestDto): Promise<LoginResponseDto> {
    return this.factory.createLoginUseCase().execute(request);
  }

  async logout(request: LogoutRequestDto): Promise<void> {
    await this.factory.createLogoutUseCase().execute(request);
  }

  async verifyEmail(request: VerifyEmailRequestDto): Promise<VerifyEmailResponseDto> {
    return this.factory.createVerifyEmailUseCase().execute(request);
  }
}

export * from './use-cases';
