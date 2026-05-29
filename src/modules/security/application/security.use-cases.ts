/**
 * 🛡️ SECURITY USE CASES - SERVICE AGGREGATOR PATTERN
 *
 * 🎯 PROPÓSITO:
 * Este archivo implementa un punto único de entrada para todos los casos de uso
 * relacionados con seguridad, siguiendo el patrón Service Aggregator.
 *
 * 🏗️ ARQUITECTURA:
 * - Clean Architecture con casos de uso individuales
 * - Inyección de dependencias manual
 * - Simplifica la integración con middleware y controladores
 *
 * 📋 FUNCIONALIDAD:
 * - Centraliza la inicialización de casos de uso de seguridad
 * - Proporciona métodos públicos para detección, análisis y bloqueo
 * - Re-exporta casos de uso individuales para pruebas o uso directo
 */

import { SecurityDetectionService } from './services/security-detection.service';
import { ThreatIntelligenceService } from './services/threat-intelligence.service';
import { SecurityOrchestrationService } from './services/security-orchestration.service';
import { IDomainEventDispatcher } from '@/shared/domain/domain-event-dispatcher';

import {
  DetectThreatUseCase,
  type DetectThreatRequestDto,
  type DetectThreatResponseDto,
} from './use-cases/detect-threat.use-case';

import {
  AnalyzeSecurityPatternsUseCase,
  type AnalyzeSecurityPatternsRequestDto,
  type AnalyzeSecurityPatternsResponseDto,
} from './use-cases/analyze-security-patterns.use-case';

import {
  BlockMaliciousIPUseCase,
  type BlockMaliciousIPRequestDto,
  type BlockMaliciousIPResponseDto,
  type UnblockIPRequestDto,
  type UnblockIPResponseDto,
  type GetBlockedIPsRequestDto,
  type GetBlockedIPsResponseDto,
} from './use-cases/block-malicious-ip.use-case';

export interface ISecurityUseCaseDependencies {
  securityDetectionService: SecurityDetectionService;
  threatIntelligenceService: ThreatIntelligenceService;
  securityOrchestrationService: SecurityOrchestrationService;
  domainEventDispatcher: IDomainEventDispatcher;
  logger: any;
}

export class SecurityUseCases {
  private detectThreatUseCase: DetectThreatUseCase;
  private analyzeSecurityPatternsUseCase: AnalyzeSecurityPatternsUseCase;
  private blockMaliciousIPUseCase: BlockMaliciousIPUseCase;
  private dependencies: ISecurityUseCaseDependencies;

  constructor(dependencies: ISecurityUseCaseDependencies) {
    this.dependencies = dependencies;
    
    this.detectThreatUseCase = new DetectThreatUseCase(
      dependencies.securityDetectionService,
      dependencies.threatIntelligenceService,
      dependencies.domainEventDispatcher
    );

    this.analyzeSecurityPatternsUseCase = new AnalyzeSecurityPatternsUseCase(
      dependencies.threatIntelligenceService,
      dependencies.logger
    );

    this.blockMaliciousIPUseCase = new BlockMaliciousIPUseCase(
      dependencies.securityOrchestrationService,
      dependencies.logger
    );
  }

  /**
   * 🔍 DETECCIÓN DE AMENAZAS
   * Detecta amenazas en requests HTTP en tiempo real
   */
  async detectThreat(request: DetectThreatRequestDto): Promise<DetectThreatResponseDto> {
    return this.detectThreatUseCase.execute(request);
  }

  /**
   * 📊 ANÁLISIS DE PATRONES
   * Analiza patrones de seguridad y detecta anomalías
   */
  async analyzeSecurityPatterns(
    request: AnalyzeSecurityPatternsRequestDto
  ): Promise<AnalyzeSecurityPatternsResponseDto> {
    return this.analyzeSecurityPatternsUseCase.execute(request);
  }

  /**
   * 🚫 BLOQUEO DE IPS MALICIOSAS
   * Bloquea IPs identificadas como maliciosas
   */
  async blockMaliciousIP(request: BlockMaliciousIPRequestDto): Promise<BlockMaliciousIPResponseDto> {
    return this.blockMaliciousIPUseCase.blockIP(request);
  }

  /**
   * ✅ DESBLOQUEO DE IPS
   * Desbloquea IPs previamente bloqueadas
   */
  async unblockIP(request: UnblockIPRequestDto): Promise<UnblockIPResponseDto> {
    return this.blockMaliciousIPUseCase.unblockIP(request);
  }

  /**
   * 📋 CONSULTAR IPS BLOQUEADAS
   * Obtiene la lista de IPs bloqueadas con filtros
   */
  async getBlockedIPs(request: GetBlockedIPsRequestDto): Promise<GetBlockedIPsResponseDto> {
    return this.blockMaliciousIPUseCase.getBlockedIPs(request);
  }

  /**
   * 🎯 PIPELINE COMPLETO DE SEGURIDAD
   * Ejecuta el pipeline completo: detección → análisis → acción
   */
  async executeSecurityPipeline(request: {
    context: any;
    requestData: any;
    sessionId?: string;
    userId?: string;
  }) {
    return this.dependencies.securityOrchestrationService.orchestrateSecurityPipeline(request);
  }

  /**
   * 🧹 LIMPIEZA DE BLOQUEOS EXPIRADOS
   * Limpia automáticamente los bloqueos temporales que han expirado
   */
  async cleanupExpiredBlocks(): Promise<void> {
    return this.dependencies.securityOrchestrationService.cleanupExpiredBlocks();
  }

  // ==========================================
  // ACCESO DIRECTO A SERVICIOS (para casos avanzados)
  // ==========================================

  /**
   * Acceso directo al servicio de detección
   */
  get detectionService(): SecurityDetectionService {
    return this.dependencies.securityDetectionService;
  }

  /**
   * Acceso directo al servicio de análisis de amenazas
   */
  get analysisService(): ThreatIntelligenceService {
    return this.dependencies.threatIntelligenceService;
  }

  /**
   * Acceso directo al servicio de orquestación
   */
  get orchestrationService(): SecurityOrchestrationService {
    return this.dependencies.securityOrchestrationService;
  }
}

// ==========================================
// RE-EXPORTAR TIPOS PARA FACILITAR IMPORTS
// ==========================================

export type {
  DetectThreatRequestDto,
  DetectThreatResponseDto,
  AnalyzeSecurityPatternsRequestDto,
  AnalyzeSecurityPatternsResponseDto,
  BlockMaliciousIPRequestDto,
  BlockMaliciousIPResponseDto,
  UnblockIPRequestDto,
  UnblockIPResponseDto,
  GetBlockedIPsRequestDto,
  GetBlockedIPsResponseDto,
};

// ==========================================
// RE-EXPORTAR CASOS DE USO INDIVIDUALES
// ==========================================

export {
  DetectThreatUseCase,
  AnalyzeSecurityPatternsUseCase,
  BlockMaliciousIPUseCase,
};
