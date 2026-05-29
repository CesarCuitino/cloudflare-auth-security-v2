import type { Bindings } from '@/config/env';
import { AuthUseCases } from '@/modules/auth/application/auth.use-cases';
import { D1AuthRepository } from '@/modules/auth/infrastructure/repositories';
import { JwtService } from '@/modules/auth/infrastructure/services';
import { AuthenticationController } from '@/modules/auth/infrastructure/controllers';
import { D1UserRepository } from '@/modules/user/infrastructure/repositories/d1.user.repository';
import {
  type IEmailService,
  EmailServiceFactory,
  PasswordService,
  /*type ISecurityService,
  SecurityService,*/
} from '@/services';
import { DomainEventDispatcher } from '@/shared/domain/domain-event-dispatcher';
import { UserController } from '@/modules/user/infrastructure/controllers';
import { LoggerService, ILogger } from '@/services/logger/logger.service';
import type { DrizzleD1Database } from 'drizzle-orm/d1';
import { DomainError } from '@/shared/domain/shared.domain-error';
import { ERROR_CODES } from '@/shared/domain/error-codes';
//import { DrizzleSecurityService } from '@/modules/security/infrastructure/services/drizzle-security.service';

/**
 * Container de servicios usando el patrón Service Locator
 * Maneja la creación e inyección de dependencias
 */
export class ServiceContainer {
  private static instances = new Map<string, any>();

  /**
   * Configura todos los servicios necesarios para la aplicación
   */
  static configure(env: Bindings, database: DrizzleD1Database): void {
    // Limpiar instancias previas
    this.instances.clear();

    // Logger
    const logger: ILogger = new LoggerService({ level: 'info' });
    this.instances.set('logger', logger);

    // Repositorios
    const authRepository = new D1AuthRepository(database);
    const userRepository = new D1UserRepository(database, logger);
    this.instances.set('authRepository', authRepository);
    this.instances.set('userRepository', userRepository);

    // Servicios
    const emailService = EmailServiceFactory.create(env);
    const jwtService = new JwtService(env);
    const passwordService = new PasswordService();
    //const securityService = new SecurityService();

    this.instances.set('emailService', emailService);
    this.instances.set('jwtService', jwtService);
    this.instances.set('passwordService', passwordService);
    //this.instances.set('securityService', securityService);

    // DomainEventDispatcher global
    const domainEventDispatcher = new DomainEventDispatcher();
    this.instances.set('domainEventDispatcher', domainEventDispatcher);

    // Casos de uso Auth
    const authUseCases = new AuthUseCases({
      userRepository,
      tokenRepository: authRepository.tokenRepository,
      sessionRepository: authRepository.sessionRepository,
      domainEventDispatcher,
      jwtService,
      passwordService,
      //securityService,
      env,
    });
    this.instances.set('authUseCases', authUseCases);

    // Controllers especializados (sin facade innecesario)
    const authenticationController = new AuthenticationController(authUseCases);
    this.instances.set('authenticationController', authenticationController);

    // Log información del proveedor de email
    const providerInfo = EmailServiceFactory.getProviderInfo(env);
    logger.info('Email Service configurado', {
      provider: providerInfo.name,
      description: providerInfo.description,
      service: 'ServiceContainer',
    });

    // Validar configuración
    const validation = EmailServiceFactory.validateConfiguration(env);
    if (!validation.isValid) {
      logger.error('Errores de configuración de email', undefined, {
        errors: validation.errors,
        service: 'ServiceContainer',
      });
    }
    if (validation.warnings.length > 0) {
      logger.warn('⚠️ Advertencias de configuración de email:', { warnings: validation.warnings });
    }
  }
  static get<T>(serviceName: string): T {
    const instance = this.instances.get(serviceName);
    if (!instance) {
      throw DomainError.create(
        ERROR_CODES.SERVICE_NOT_FOUND,
        { serviceName }
      );
    }
    return instance;
  }

  static has(serviceName: string): boolean {
    return this.instances.has(serviceName);
  }

  static getAuthUseCases(): AuthUseCases {
    return this.get<AuthUseCases>('authUseCases');
  }

  static getJwtService(): JwtService {
    return this.get<JwtService>('jwtService');
  }

  static getPasswordService(): PasswordService {
    return this.get<PasswordService>('passwordService');
  }
  static getEmailService(): IEmailService {
    return this.get<IEmailService>('emailService');
  }

  static getUserRepository(): D1UserRepository {
    return this.get<D1UserRepository>('userRepository');
  }
  static getUserController(): UserController {
    return this.get<UserController>('userController');
  }
  static getAuthController(): AuthenticationController {
    return this.get<AuthenticationController>('authenticationController');
  }
  static getDomainEventDispatcher(): DomainEventDispatcher {
    return this.get<DomainEventDispatcher>('domainEventDispatcher');
  }
  static getLogger(): ILogger {
    return this.get<ILogger>('logger');
  }
  /*
  static getSecurityService(): ISecurityService {
    return this.get<ISecurityService>('securityService');
  }*/
}
