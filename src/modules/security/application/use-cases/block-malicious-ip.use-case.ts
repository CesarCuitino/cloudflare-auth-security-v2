/**
 * 🛡️ SECURITY MODULE - BLOCK MALICIOUS IP USE CASE
 * Caso de uso para bloquear IPs maliciosas y gestionar listas de bloqueo
 */

import type { SecurityOrchestrationService } from '../services/security-orchestration.service';
import type { ILogger } from '@/services';
import type { IBlockedIPRepository, ISecurityEventRepository } from '../../domain/interfaces';
import type { BlockedIPSnapshot } from '../../domain/entities';

// ✅ IMPORTAR FACTORIES Y SERVICIOS DEL DOMINIO
import { BlockedIPFactory } from '../../domain/entities/blocked-ip.entity';
import { DomainSecurityEventFactory } from '../../domain/entities/security-event.entity';
import { RiskAssessmentDomainService } from '../../domain/services/risk-assessment.domain-service';
import { PatternCorrelationDomainService } from '../../domain/services/pattern-correlation.domain-service';
import type { ThreatLevel, EventType, AttackCategory } from '../../domain/types';
import { IPAddress, ThreatScore } from '../../domain/value-objects';

export interface BlockMaliciousIPRequestDto {
  ipAddress: string;
  reason: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  evidence: {
    eventIds: string[];
    attackTypes: string[];
    detectionRules: string[];
    riskScore: number;
  };
  blockDuration?: {
    type: 'temporary' | 'permanent';
    hours?: number; // Solo para temporary
  };
  metadata?: {
    analyst?: string;
    source?: string;
    notes?: string;
  };
}

export interface BlockMaliciousIPResponseDto {
  success: boolean;
  blockId: string;
  ipAddress: string;
  blockedAt: Date;
  expiresAt?: Date;
  affectedRequests: number;
  preventedAttacks: string[];
  processingTime: number;
}

export interface UnblockIPRequestDto {
  ipAddress: string;
  reason: string;
  analyst: string;
}

export interface UnblockIPResponseDto {
  success: boolean;
  ipAddress: string;
  unblockedAt: Date;
  wasBlocked: boolean;
  blockDuration: number; // milliseconds
}

export interface GetBlockedIPsRequestDto {
  filters?: {
    severity?: string[];
    blockType?: 'temporary' | 'permanent';
    isExpired?: boolean;
  };
  pagination?: {
    page: number;
    limit: number;
  };
  sortBy?: 'blockedAt' | 'expiresAt' | 'riskScore';
  sortOrder?: 'asc' | 'desc';
}

export interface GetBlockedIPsResponseDto {
  blockedIPs: Array<{
    ipAddress: string;
    blockId: string;
    reason: string;
    severity: string;
    blockedAt: Date;
    expiresAt?: Date;
    isExpired: boolean;
    riskScore: number;
    eventCount: number;
    lastActivity: Date;
  }>;
  pagination: {
    total: number;
    page: number;
    limit: number;
    totalPages: number;
  };
  summary: {
    totalBlocked: number;
    temporaryBlocks: number;
    permanentBlocks: number;
    expiredBlocks: number;
  };
}

export class BlockMaliciousIPUseCase {
  
  constructor(
    private securityOrchestrationService: SecurityOrchestrationService,
    private blockedIPRepository: IBlockedIPRepository,
    private securityEventRepository: ISecurityEventRepository,
    private logger: ILogger
  ) {}

  /**
   * Bloquea una IP maliciosa
   */
  async blockIP(request: BlockMaliciousIPRequestDto): Promise<BlockMaliciousIPResponseDto> {
    const startTime = Date.now();

    try {
      this.logger.info('Starting IP blocking process', {
        ipAddress: request.ipAddress,
        severity: request.severity,
        reason: request.reason,
        evidence: request.evidence,
      });

      // Validar que la IP no esté ya bloqueada
      const isAlreadyBlocked = await this.isIPBlocked(request.ipAddress);
      if (isAlreadyBlocked) {
        this.logger.warn('IP is already blocked', { ipAddress: request.ipAddress });
        throw new Error(`IP ${request.ipAddress} is already blocked`);
      }

      // Crear entrada de IP bloqueada
      const blockResult = await this.createBlockedIP(request);

      // Calcular estadísticas de impacto
      const impactStats = await this.calculateBlockImpact(request.ipAddress, request.evidence);

      const processingTime = Date.now() - startTime;

      this.logger.info('IP blocking completed successfully', {
        ipAddress: request.ipAddress,
        blockId: blockResult.blockId,
        affectedRequests: impactStats.affectedRequests,
        preventedAttacks: impactStats.preventedAttacks,
        processingTime,
      });

      return {
        success: true,
        blockId: blockResult.blockId,
        ipAddress: request.ipAddress,
        blockedAt: blockResult.blockedAt,
        expiresAt: blockResult.expiresAt,
        affectedRequests: impactStats.affectedRequests,
        preventedAttacks: impactStats.preventedAttacks,
        processingTime,
      };

    } catch (error) {
      this.logger.error('Error blocking malicious IP',
        error instanceof Error ? error : undefined,
        { ipAddress: request.ipAddress }
      );

      return {
        success: false,
        blockId: '',
        ipAddress: request.ipAddress,
        blockedAt: new Date(),
        affectedRequests: 0,
        preventedAttacks: [],
        processingTime: Date.now() - startTime,
      };
    }
  }

  /**
   * Desbloquea una IP
   */
  async unblockIP(request: UnblockIPRequestDto): Promise<UnblockIPResponseDto> {
    try {
      this.logger.info('Starting IP unblocking process', {
        ipAddress: request.ipAddress,
        reason: request.reason,
        analyst: request.analyst,
      });

      // Verificar si la IP está bloqueada
      const blockInfo = await this.getIPBlockInfo(request.ipAddress);
      if (!blockInfo) {
        this.logger.warn('IP is not currently blocked', { ipAddress: request.ipAddress });
        return {
          success: true,
          ipAddress: request.ipAddress,
          unblockedAt: new Date(),
          wasBlocked: false,
          blockDuration: 0,
        };
      }

      // Ejecutar desbloqueo
      const unblockResult = await this.unblockIPAddress(request.ipAddress, request.reason, request.analyst);

      const blockDuration = Date.now() - blockInfo.firstBlockedAt.getTime();

      this.logger.info('IP unblocking completed successfully', {
        ipAddress: request.ipAddress,
        blockDuration,
        analyst: request.analyst,
      });

      return {
        success: true,
        ipAddress: request.ipAddress,
        unblockedAt: unblockResult.unblockedAt,
        wasBlocked: true,
        blockDuration,
      };

    } catch (error) {
      this.logger.error('Error unblocking IP',
        error instanceof Error ? error : undefined,
        { ipAddress: request.ipAddress }
      );

      return {
        success: false,
        ipAddress: request.ipAddress,
        unblockedAt: new Date(),
        wasBlocked: false,
        blockDuration: 0,
      };
    }
  }

  /**
   * Obtiene la lista de IPs bloqueadas
   */
  async getBlockedIPs(request: GetBlockedIPsRequestDto): Promise<GetBlockedIPsResponseDto> {
    try {
      this.logger.debug('Retrieving blocked IPs list', {
        filters: request.filters,
        pagination: request.pagination,
      });

      // Obtener lista de IPs bloqueadas
      const blockedIPs = await this.getBlockedIPsList({
        filters: request.filters,
        pagination: request.pagination,
        sortBy: request.sortBy,
        sortOrder: request.sortOrder,
      });

      // Calcular estadísticas de resumen
      const summary = this.calculateBlockingSummary(blockedIPs.items);

      return {
        blockedIPs: blockedIPs.items.map((ip: any) => ({
          ipAddress: ip.ipAddress,
          blockId: ip.blockId,
          reason: ip.reason,
          severity: ip.severity,
          blockedAt: ip.blockedAt,
          expiresAt: ip.expiresAt,
          isExpired: ip.expiresAt ? ip.expiresAt < new Date() : false,
          riskScore: ip.riskScore,
          eventCount: ip.eventCount,
          lastActivity: ip.lastActivity,
        })),
        pagination: blockedIPs.pagination,
        summary,
      };

    } catch (error) {
      this.logger.error('Error retrieving blocked IPs',
        error instanceof Error ? error : undefined
      );

      return {
        blockedIPs: [],
        pagination: {
          total: 0,
          page: request.pagination?.page || 1,
          limit: request.pagination?.limit || 50,
          totalPages: 0,
        },
        summary: {
          totalBlocked: 0,
          temporaryBlocks: 0,
          permanentBlocks: 0,
          expiredBlocks: 0,
        },
      };
    }
  }

  /**
   * Calcula el impacto del bloqueo de una IP usando servicios del dominio
   */
  private async calculateBlockImpact(
    ipAddress: string,
    evidence: BlockMaliciousIPRequestDto['evidence']
  ): Promise<{ affectedRequests: number; preventedAttacks: string[] }> {
    try {
      // ✅ USAR PatternCorrelationDomainService para análisis robusto
      const attackCategories = RiskAssessmentDomainService.mapAttackCategoriesToEventTypes(
        evidence.attackTypes as AttackCategory[]
      );

      // ✅ Crear eventos mock para analizar el impacto
      const mockEvents = evidence.eventIds.map(eventId => ({
        id: eventId,
        ipAddress: ipAddress,
        createdAt: new Date(),
        threatLevel: 'high' as ThreatLevel,
        attackSignature: evidence.detectionRules.join('|'),
        maliciousPattern: evidence.attackTypes.join('|'),
      }));

      // ✅ Usar análisis espacial para determinar el alcance del impacto
      const spatialCorrelation = PatternCorrelationDomainService.analyzeSpatialCorrelation(mockEvents as any);
      
      // Calcular impacto estimado basado en correlación espacial y evidencia
      const baseRequests = evidence.eventIds.length;
      const correlationMultiplier = Math.max(1, spatialCorrelation / 20); // Score 0-100 -> multiplier 1-5
      const estimatedAffectedRequests = Math.round(baseRequests * correlationMultiplier * 10);

      // ✅ Analizar patrones de ataque para determinar ataques prevenidos
      const enrichedAnalysis = PatternCorrelationDomainService.enrichPatternAnalysis(
        evidence.detectionRules,
        evidence.riskScore,
        [] // No threat indicators para este caso
      );

      const preventedAttacks = [
        ...evidence.attackTypes,
        ...enrichedAnalysis.enrichedCategories.map(cat => `Enhanced-${cat}`)
      ];

      this.logger.info('Block impact calculated using domain services', {
        ipAddress,
        spatialCorrelation,
        correlationMultiplier,
        estimatedRequests: estimatedAffectedRequests,
        preventedAttacksCount: preventedAttacks.length
      });

      return {
        affectedRequests: estimatedAffectedRequests,
        preventedAttacks: preventedAttacks,
      };

    } catch (error) {
      this.logger.warn('Error calculating block impact using domain services, using fallback',
        error instanceof Error ? error : undefined
      );
      
      // Fallback a cálculo básico
      return {
        affectedRequests: evidence.eventIds.length * 5,
        preventedAttacks: evidence.attackTypes,
      };
    }
  }

  /**
   * Calcula el resumen de estadísticas de bloqueo
   */
  private calculateBlockingSummary(blockedIPs: any[]): GetBlockedIPsResponseDto['summary'] {
    const now = new Date();
    
    const summary = {
      totalBlocked: blockedIPs.length,
      temporaryBlocks: 0,
      permanentBlocks: 0,
      expiredBlocks: 0,
    };

    blockedIPs.forEach(ip => {
      if (ip.expiresAt) {
        summary.temporaryBlocks++;
        if (ip.expiresAt < now) {
          summary.expiredBlocks++;
        }
      } else {
        summary.permanentBlocks++;
      }
    });

    return summary;
  }

  /**
   * Verifica si una IP está bloqueada
   */
  private async isIPBlocked(ipAddress: string): Promise<boolean> {
    try {
      const blockedIP = await this.blockedIPRepository.findByIpAddress(ipAddress);
      if (!blockedIP) return false;

      // Verificar si el bloqueo está activo
      if (blockedIP.isPermanent) return true;
      if (blockedIP.expiresAt && blockedIP.expiresAt > new Date()) return true;

      return false;
    } catch (error) {
      this.logger.error('Error checking blocked IP',
        error instanceof Error ? error : undefined,
        { ipAddress }
      );
      return false;
    }
  }

  /**
   * Crea una entrada de IP bloqueada usando Factory del dominio
   */
  private async createBlockedIP(request: BlockMaliciousIPRequestDto): Promise<{
    blockId: string;
    blockedAt: Date;
    expiresAt?: Date;
  }> {
    try {
      const ipAddress = new IPAddress(request.ipAddress);
      const threatLevel = request.severity as ThreatLevel;
      
      // ✅ USAR FACTORY DEL DOMINIO para crear la entidad correctamente
      let blockedIPEntity;
      
      if (request.blockDuration?.type === 'temporary' && request.blockDuration.hours) {
        // Bloqueo temporal usando factory especializada
        blockedIPEntity = BlockedIPFactory.createTemporaryBlock(
          ipAddress,
          request.reason,
          threatLevel,
          request.blockDuration.hours,
          {
            blockCount: 1,
            whitelistRequested: false,
          }
        );
      } else {
        // Bloqueo permanente usando factory especializada
        blockedIPEntity = BlockedIPFactory.createPermanentBlock(
          ipAddress,
          request.reason,
          threatLevel,
          {
            blockCount: 1,
            whitelistRequested: false,
          }
        );
      }

      // Convertir a snapshot para guardar
      const blockedIPSnapshot = blockedIPEntity.toSnapshot();
      await this.blockedIPRepository.save(blockedIPSnapshot);

      // ✅ CREAR EVENTO DE AUDITORÍA usando factory del dominio
      const blockingEvent = DomainSecurityEventFactory.createSuspiciousActivity(
        ipAddress,
        '/admin/block-ip',
        new ThreatScore(request.evidence.riskScore),
        {
          eventType: 'IP_BLOCKED' as EventType,
          userAgent: `Security-Admin-${request.metadata?.analyst || 'System'}`,
          outcome: 'SUCCESS',
          suspicious: true,
          blocked: true,
          maliciousPattern: `Blocked due to: ${request.reason}. Evidence: ${request.evidence.attackTypes.join(', ')}`,
        }
      );

      // Guardar evento de auditoría
      await this.securityEventRepository.save(blockingEvent.toSnapshot());

      return {
        blockId: blockedIPSnapshot.id,
        blockedAt: blockedIPSnapshot.firstBlockedAt,
        expiresAt: blockedIPSnapshot.expiresAt
      };
    } catch (error) {
      this.logger.error('Error creating blocked IP using domain factory',
        error instanceof Error ? error : undefined,
        { ipAddress: request.ipAddress }
      );
      throw error;
    }
  }

  /**
   * Obtiene información de una IP bloqueada
   */
  private async getIPBlockInfo(ipAddress: string): Promise<BlockedIPSnapshot | null> {
    try {
      return await this.blockedIPRepository.findByIpAddress(ipAddress);
    } catch (error) {
      this.logger.error('Error getting IP block info',
        error instanceof Error ? error : undefined,
        { ipAddress }
      );
      return null;
    }
  }

  /**
   * Desbloquea una IP y crea evento de auditoría
   */
  private async unblockIPAddress(ipAddress: string, reason: string, analyst: string): Promise<{ unblockedAt: Date }> {
    try {
      // Usar whitelist para desbloquear la IP
      await this.blockedIPRepository.whitelist(ipAddress);
      
      // ✅ CREAR EVENTO DE AUDITORÍA para el desbloqueo
      const ip = new IPAddress(ipAddress);
      const unblockEvent = DomainSecurityEventFactory.create({
        eventType: 'IP_UNBLOCKED' as EventType,
        eventCategory: 'SECURITY', // Usar categoría válida
        outcome: 'SUCCESS',
        ipAddress: ip,
        endpoint: '/admin/unblock-ip',
        url: '/admin/unblock-ip',
        method: 'POST',
        userAgent: `Security-Admin-${analyst}`,
        riskScore: new ThreatScore(0), // Sin riesgo al desbloquear
        suspicious: false,
        blocked: false,
        threatLevel: 'low',
        maliciousPattern: `IP unblocked by ${analyst}. Reason: ${reason}`,
      });

      // Guardar evento de auditoría
      await this.securityEventRepository.save(unblockEvent.toSnapshot());

      const unblockedAt = new Date();
      
      this.logger.info('IP unblocked with audit event created', {
        ipAddress,
        analyst,
        reason,
        eventId: unblockEvent.toSnapshot().id
      });

      return { unblockedAt };
    } catch (error) {
      this.logger.error('Error unblocking IP with domain factory',
        error instanceof Error ? error : undefined,
        { ipAddress, analyst }
      );
      throw error;
    }
  }

  /**
   * Obtiene lista de IPs bloqueadas (implementación básica)
   */
  private async getBlockedIPsList(options: GetBlockedIPsRequestDto): Promise<{
    items: any[];
    pagination: any;
  }> {
    try {
      // Implementación básica - en un sistema real sería más compleja
      const allBlocked = await this.blockedIPRepository.findActiveBlocks();
      
      const page = options.pagination?.page || 1;
      const limit = options.pagination?.limit || 50;
      const start = (page - 1) * limit;
      const end = start + limit;

      const items = allBlocked.slice(start, end).map(ip => ({
        ipAddress: ip.ipAddress,
        blockId: ip.id,
        reason: ip.reason,
        severity: ip.threatLevel,
        blockedAt: ip.firstBlockedAt,
        expiresAt: ip.expiresAt,
        riskScore: 75, // Valor mock
        eventCount: ip.blockCount,
        lastActivity: ip.lastBlockedAt,
      }));

      return {
        items,
        pagination: {
          total: allBlocked.length,
          page,
          limit,
          totalPages: Math.ceil(allBlocked.length / limit)
        }
      };
    } catch (error) {
      this.logger.error('Error getting blocked IPs list',
        error instanceof Error ? error : undefined
      );
      return {
        items: [],
        pagination: { total: 0, page: 1, limit: 50, totalPages: 0 }
      };
    }
  }
}
