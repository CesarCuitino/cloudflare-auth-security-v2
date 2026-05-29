/**
 * 🛡️ SECURITY MODULE - SECURITY REPORTING SERVICE
 * Servicio especializado para generación de reportes de seguridad
 * 
 * @description
 * Implementa la interfaz ISecurityReportingService con responsabilidad única
 * para la generación y análisis de reportes de seguridad. Se enfoca en:
 * - Recolección y agregación de datos de eventos de seguridad
 * - Cálculo de métricas y estadísticas de seguridad
 * - Generación de reportes consolidados
 * - Análisis de tendencias y patrones temporales
 * 
 * @architecture Clean Architecture - Application Service Layer
 * @principles SOLID, Single Responsibility, Domain-Driven Design
 */

import type { SecurityEventSnapshot } from '../../domain/entities';
import type { ISecurityEventRepository } from '../../domain/interfaces/repository.interfaces';
import type { 
  ISecurityReportingService,
  TimeRange, 
  BasicSecurityReport 
} from '../../domain/interfaces/service.interfaces';
import type { ThreatLevel, EventType, AttackCategory } from '../../domain/types';
import { PatternCorrelationDomainService } from '../../domain/services/pattern-correlation.domain-service';

// =============================================================================
// 📋 TIPOS DE DATOS ESPECÍFICOS DEL SERVICIO
// =============================================================================

export interface ReportingConfig {
  readonly maxTimeRangeDays: number;
  readonly defaultPageSize: number;
  readonly enableDetailedMetrics: boolean;
  readonly cacheTtlMinutes: number;
}

export interface SecurityMetrics {
  readonly totalEvents: number;
  readonly threatsBlocked: number;
  readonly uniqueAttackerIPs: number;
  readonly topThreats: ThreatSummary[];
  readonly threatDistribution: ThreatDistribution;
  readonly temporalAnalysis: TemporalAnalysis;
  readonly blockingEffectiveness: BlockingEffectiveness;
}

export interface ThreatSummary {
  readonly name: string;
  readonly count: number;
  readonly percentage: number;
  readonly severity: ThreatLevel;
  readonly category: AttackCategory;
}

export interface ThreatDistribution {
  readonly byLevel: Record<ThreatLevel, number>;
  readonly byCategory: Record<AttackCategory, number>;
  readonly byEventType: Record<EventType, number>;
}

export interface TemporalAnalysis {
  readonly peakHour: number;
  readonly peakDay: string;
  readonly trendsAnalysis: 'increasing' | 'decreasing' | 'stable';
  readonly hourlyDistribution: number[];
  readonly dailyDistribution: Record<string, number>;
}

export interface BlockingEffectiveness {
  readonly totalBlocked: number;
  readonly blockingRate: number; // 0-100%
  readonly falsePositiveRate: number; // Estimado
  readonly topBlockedCategories: Array<{ category: AttackCategory; count: number }>;
}

interface ReportGenerationContext {
  readonly requestedTimeRange: TimeRange;
  readonly actualTimeRange: TimeRange;
  readonly eventCount: number;
  readonly generationStartTime: Date;
  readonly processingTimeMs: number;
}

// =============================================================================
// 🛡️ SERVICIO DE REPORTES DE SEGURIDAD
// =============================================================================

export class SecurityReportingService implements ISecurityReportingService {
  private readonly config: ReportingConfig;
  private readonly reportCache: Map<string, { report: BasicSecurityReport; timestamp: Date }> = new Map();

  private readonly defaultConfig: ReportingConfig = {
    maxTimeRangeDays: 90,        // Máximo 90 días para reportes
    defaultPageSize: 10000,      // Tamaño de página por defecto
    enableDetailedMetrics: true,  // Incluir métricas detalladas
    cacheTtlMinutes: 30,         // Cache válido por 30 minutos
  };

  constructor(
    private readonly securityEventRepository: ISecurityEventRepository,
    config?: Partial<ReportingConfig>
  ) {
    this.config = { ...this.defaultConfig, ...config };
    
    // Configurar limpieza periódica del cache
    this.setupCacheCleanup();
    
    console.info('[SecurityReportingService] Initialized with configuration:', this.config);
  }

  // =============================================================================
  // 🔍 MÉTODO PÚBLICO - INTERFAZ ISecurityReportingService
  // =============================================================================

  /**
   * Genera reporte básico de seguridad para un rango de tiempo específico
   */
  async generateSecurityReport(timeRange: TimeRange): Promise<BasicSecurityReport> {
    const generationStartTime = new Date();
    
    try {
      console.info('[SecurityReportingService] Starting report generation', {
        timeRange: {
          start: timeRange.start.toISOString(),
          end: timeRange.end.toISOString(),
        }
      });

      // 1. Validar el rango de tiempo
      this.validateTimeRange(timeRange);

      // 2. Verificar cache
      const cacheKey = this.generateCacheKey(timeRange);
      const cachedReport = this.getCachedReport(cacheKey);
      if (cachedReport) {
        console.info('[SecurityReportingService] Returning cached report', { cacheKey });
        return cachedReport;
      }

      // 3. Obtener eventos del repositorio
      const events = await this.fetchSecurityEvents(timeRange);
      
      // 4. Calcular métricas de seguridad
      const metrics = this.calculateSecurityMetrics(events);

      // 5. Generar resumen de amenazas
      const threatSummary = this.generateThreatSummary(metrics);

      // 6. Construir contexto de generación
      const context = this.buildGenerationContext(
        timeRange, 
        events.length, 
        generationStartTime
      );

      // 7. Construir reporte final
      const report: BasicSecurityReport = {
        summary: {
          totalEvents: metrics.totalEvents,
          threatsBlocked: metrics.threatsBlocked,
          topThreats: threatSummary,
        },
        timeRange,
        generatedAt: generationStartTime,
      };

      // 8. Guardar en cache
      this.cacheReport(cacheKey, report);

      console.info('[SecurityReportingService] Report generation completed', {
        totalEvents: metrics.totalEvents,
        threatsBlocked: metrics.threatsBlocked,
        processingTimeMs: context.processingTimeMs,
      });

      return report;

    } catch (error) {
      console.error('[SecurityReportingService] Error generating security report', {
        timeRange,
        error: error instanceof Error ? error.message : 'Unknown error',
      });

      // Retornar reporte seguro en caso de error
      return this.createSafeReport(timeRange, generationStartTime);
    }
  }

  // =============================================================================
  // 🔍 VALIDACIÓN Y OBTENCIÓN DE DATOS
  // =============================================================================

  /**
   * Valida que el rango de tiempo cumple con las reglas de negocio
   */
  private validateTimeRange(timeRange: TimeRange): void {
    const { start, end } = timeRange;

    // Validar que start < end
    if (start >= end) {
      throw new Error('[SecurityReportingService] Invalid time range: start must be before end');
    }

    // Validar que no sea rango futuro
    const now = new Date();
    if (end > now) {
      throw new Error('[SecurityReportingService] Invalid time range: end date cannot be in the future');
    }

    // Validar duración máxima
    const rangeDays = (end.getTime() - start.getTime()) / (1000 * 60 * 60 * 24);
    if (rangeDays > this.config.maxTimeRangeDays) {
      throw new Error(`[SecurityReportingService] Time range too large: maximum ${this.config.maxTimeRangeDays} days allowed, got ${rangeDays} days`);
    }

    // Validar que no sea rango vacío (menos de 1 minuto)
    const rangeMinutes = (end.getTime() - start.getTime()) / (1000 * 60);
    if (rangeMinutes < 1) {
      throw new Error('[SecurityReportingService] Time range too small: minimum 1 minute required');
    }
  }

  /**
   * Obtiene eventos de seguridad del repositorio
   */
  private async fetchSecurityEvents(timeRange: TimeRange): Promise<SecurityEventSnapshot[]> {
    try {
      const events = await this.securityEventRepository.findByTimeRange(
        timeRange.start,
        timeRange.end
      );

      console.debug('[SecurityReportingService] Fetched security events', {
        eventCount: events.length,
        timeRange: {
          start: timeRange.start.toISOString(),
          end: timeRange.end.toISOString(),
        }
      });

      return events;

    } catch (error) {
      console.error('[SecurityReportingService] Error fetching security events', {
        timeRange,
        error: error instanceof Error ? error.message : 'Unknown error',
      });

      // En caso de error, retornar array vacío para permitir continuar con el reporte
      return [];
    }
  }

  // =============================================================================
  // 🔍 CÁLCULO DE MÉTRICAS
  // =============================================================================

  /**
   * Calcula métricas completas de seguridad
   */
  private calculateSecurityMetrics(events: SecurityEventSnapshot[]): SecurityMetrics {
    const totalEvents = events.length;
    const threatsBlocked = this.countBlockedThreats(events);
    const uniqueAttackerIPs = this.countUniqueAttackerIPs(events);
    const topThreats = this.calculateTopThreats(events);
    const threatDistribution = this.calculateThreatDistribution(events);
    const temporalAnalysis = this.calculateTemporalAnalysis(events);
    const blockingEffectiveness = this.calculateBlockingEffectiveness(events);

    return {
      totalEvents,
      threatsBlocked,
      uniqueAttackerIPs,
      topThreats,
      threatDistribution,
      temporalAnalysis,
      blockingEffectiveness,
    };
  }

  /**
   * Cuenta amenazas bloqueadas
   */
  private countBlockedThreats(events: SecurityEventSnapshot[]): number {
    return events.filter(event => event.blocked === true).length;
  }

  /**
   * Cuenta IPs únicas de atacantes
   */
  private countUniqueAttackerIPs(events: SecurityEventSnapshot[]): number {
    const maliciousEvents = events.filter(event => 
      event.blocked === true || 
      event.threatLevel === 'high' || 
      event.threatLevel === 'critical' ||
      event.suspicious === true
    );

    const uniqueIPs = new Set(maliciousEvents.map(event => event.ipAddress));
    return uniqueIPs.size;
  }

  /**
   * Calcula las principales amenazas
   */
  private calculateTopThreats(events: SecurityEventSnapshot[]): ThreatSummary[] {
    const threatCounts = new Map<string, {
      count: number;
      severity: ThreatLevel;
      category: AttackCategory;
      eventType: EventType;
    }>();

    // Contar amenazas por tipo de evento
    for (const event of events) {
      if (event.threatLevel && ['medium', 'high', 'critical'].includes(event.threatLevel)) {
        const key = event.eventType;
        const existing = threatCounts.get(key);
        
        if (existing) {
          existing.count++;
          // Mantener la severidad más alta
          if (this.getThreatLevelWeight(event.threatLevel) > this.getThreatLevelWeight(existing.severity)) {
            existing.severity = event.threatLevel;
          }
        } else {
          threatCounts.set(key, {
            count: 1,
            severity: event.threatLevel,
            category: this.mapEventTypeToCategory(event.eventType),
            eventType: event.eventType,
          });
        }
      }
    }

    // Convertir a array y ordenar por frecuencia
    const topThreats: ThreatSummary[] = Array.from(threatCounts.entries())
      .map(([name, data]) => ({
        name,
        count: data.count,
        percentage: Math.round((data.count / events.length) * 100 * 100) / 100, // 2 decimales
        severity: data.severity,
        category: data.category,
      }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10); // Top 10

    return topThreats;
  }

  /**
   * Calcula distribución de amenazas
   */
  private calculateThreatDistribution(events: SecurityEventSnapshot[]): ThreatDistribution {
    const byLevel: Record<ThreatLevel, number> = {
      low: 0,
      medium: 0,
      high: 0,
      critical: 0,
    };

    const byCategory: Record<AttackCategory, number> = {} as Record<AttackCategory, number>;
    const byEventType: Record<EventType, number> = {} as Record<EventType, number>;

    for (const event of events) {
      // Distribución por nivel
      if (event.threatLevel) {
        byLevel[event.threatLevel]++;
      }

      // Distribución por categoría
      const category = this.mapEventTypeToCategory(event.eventType);
      byCategory[category] = (byCategory[category] || 0) + 1;

      // Distribución por tipo de evento
      byEventType[event.eventType] = (byEventType[event.eventType] || 0) + 1;
    }

    return { byLevel, byCategory, byEventType };
  }

  /**
   * Calcula análisis temporal
   * MEJORADO: Usa PatternCorrelationDomainService para análisis avanzado
   */
  private calculateTemporalAnalysis(events: SecurityEventSnapshot[]): TemporalAnalysis {
    const hourlyDistribution = new Array(24).fill(0);
    const dailyDistribution: Record<string, number> = {};
    
    let peakHour = 0;
    let maxHourlyCount = 0;

    for (const event of events) {
      if (event.createdAt) {
        const hour = event.createdAt.getHours();
        const dayKey = event.createdAt.toISOString().split('T')[0]; // YYYY-MM-DD

        // Análisis por hora
        hourlyDistribution[hour]++;
        if (hourlyDistribution[hour] > maxHourlyCount) {
          maxHourlyCount = hourlyDistribution[hour];
          peakHour = hour;
        }

        // Análisis por día
        dailyDistribution[dayKey] = (dailyDistribution[dayKey] || 0) + 1;
      }
    }

    // Encontrar día con más actividad
    const peakDay = Object.entries(dailyDistribution)
      .sort(([,a], [,b]) => b - a)[0]?.[0] || 'N/A';

    // ✅ MEJORADO: Usar análisis temporal robusto del domain service
    const temporalScore = PatternCorrelationDomainService.analyzeTemporalCorrelation(events);
    
    // Análisis de tendencias (mejorado con análisis temporal del domain service)
    const dailyValues = Object.values(dailyDistribution);
    let trendsAnalysis = this.analyzeTrends(dailyValues);
    
    // Refinar tendencias usando el score temporal robusto
    if (temporalScore > 80) {
      // Score alto indica patrones temporales muy definidos
      trendsAnalysis = 'increasing'; // Correlación temporal alta sugiere escalamiento
    } else if (temporalScore < 20) {
      // Score bajo indica dispersión temporal
      trendsAnalysis = 'stable'; // Sin patrones claros = estable
    }
    // Mantener la tendencia original para scores medios (20-80)

    return {
      peakHour,
      peakDay,
      trendsAnalysis,
      hourlyDistribution,
      dailyDistribution,
    };
  }

  /**
   * Calcula efectividad del bloqueo
   */
  private calculateBlockingEffectiveness(events: SecurityEventSnapshot[]): BlockingEffectiveness {
    const totalThreats = events.filter(e => 
      e.threatLevel && ['medium', 'high', 'critical'].includes(e.threatLevel)
    ).length;
    
    const totalBlocked = events.filter(e => e.blocked === true).length;
    const blockingRate = totalThreats > 0 ? Math.round((totalBlocked / totalThreats) * 100) : 0;
    
    // Estimación simple de falsos positivos (eventos bloqueados de nivel bajo)
    const lowThreatBlocked = events.filter(e => e.blocked === true && e.threatLevel === 'low').length;
    const falsePositiveRate = totalBlocked > 0 ? Math.round((lowThreatBlocked / totalBlocked) * 100) : 0;

    // Top categorías bloqueadas
    const blockedEvents = events.filter(e => e.blocked === true);
    const categoryCounts = new Map<AttackCategory, number>();
    
    for (const event of blockedEvents) {
      const category = this.mapEventTypeToCategory(event.eventType);
      categoryCounts.set(category, (categoryCounts.get(category) || 0) + 1);
    }

    const topBlockedCategories = Array.from(categoryCounts.entries())
      .map(([category, count]) => ({ category, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);

    return {
      totalBlocked,
      blockingRate,
      falsePositiveRate,
      topBlockedCategories,
    };
  }

  // =============================================================================
  // 🔍 GENERACIÓN DE REPORTES
  // =============================================================================

  /**
   * Genera resumen de amenazas para el reporte básico
   */
  private generateThreatSummary(metrics: SecurityMetrics): string[] {
    const summary: string[] = [];

    // Agregar principales amenazas
    const topThreats = metrics.topThreats.slice(0, 5);
    for (const threat of topThreats) {
      summary.push(`${threat.name} (${threat.count} eventos, ${threat.percentage}%)`);
    }

    // Si no hay amenazas principales, agregar información general
    if (summary.length === 0) {
      summary.push('No significant threats detected in this period');
    }

    return summary;
  }

  /**
   * Construye contexto de generación del reporte
   */
  private buildGenerationContext(
    requestedTimeRange: TimeRange, 
    eventCount: number, 
    generationStartTime: Date
  ): ReportGenerationContext {
    const processingTimeMs = Date.now() - generationStartTime.getTime();

    return {
      requestedTimeRange,
      actualTimeRange: requestedTimeRange, // Por simplicidad, son iguales
      eventCount,
      generationStartTime,
      processingTimeMs,
    };
  }

  /**
   * Crea reporte seguro en caso de error
   */
  private createSafeReport(timeRange: TimeRange, generatedAt: Date): BasicSecurityReport {
    return {
      summary: {
        totalEvents: 0,
        threatsBlocked: 0,
        topThreats: ['Report generation failed - please try again'],
      },
      timeRange,
      generatedAt,
    };
  }

  // =============================================================================
  // 🔧 UTILIDADES Y HELPERS
  // =============================================================================

  /**
   * Obtiene peso numérico del nivel de amenaza para comparaciones
   */
  private getThreatLevelWeight(level: ThreatLevel): number {
    const weights = { low: 1, medium: 2, high: 3, critical: 4 };
    return weights[level] || 0;
  }

  /**
   * Mapea tipo de evento a categoría de ataque
   */
  private mapEventTypeToCategory(eventType: EventType): AttackCategory {
    const mapping: Record<string, AttackCategory> = {
      'SQL_INJECTION_ATTEMPT': 'SQL_INJECTION',
      'XSS_ATTEMPT': 'XSS',
      'COMMAND_INJECTION_ATTEMPT': 'COMMAND_INJECTION',
      'PATH_TRAVERSAL_ATTEMPT': 'PATH_TRAVERSAL',
      'LDAP_INJECTION_ATTEMPT': 'LDAP_INJECTION',
      'NOSQL_INJECTION_ATTEMPT': 'NOSQL_INJECTION',
      'GRAPHQL_INTROSPECTION': 'GRAPHQL_ABUSE',
      'SUSPICIOUS_ACTIVITY': 'USER_AGENT_ABUSE',
      'ANOMALOUS_BEHAVIOR': 'HEADER_MANIPULATION',
      'API_ABUSE': 'ENDPOINT_ABUSE',
      'BUSINESS_LOGIC_BYPASS': 'BYPASS_ATTEMPT',
      // Valores por defecto para eventos no mapeados
    };

    return mapping[eventType] || 'USER_AGENT_ABUSE'; // Fallback por defecto
  }

  /**
   * Analiza tendencias en una serie temporal
   */
  private analyzeTrends(values: number[]): 'increasing' | 'decreasing' | 'stable' {
    if (values.length < 2) return 'stable';

    const firstHalf = values.slice(0, Math.floor(values.length / 2));
    const secondHalf = values.slice(Math.floor(values.length / 2));

    const firstAvg = firstHalf.reduce((a, b) => a + b, 0) / firstHalf.length;
    const secondAvg = secondHalf.reduce((a, b) => a + b, 0) / secondHalf.length;

    const changePercentage = ((secondAvg - firstAvg) / firstAvg) * 100;

    if (changePercentage > 15) return 'increasing';
    if (changePercentage < -15) return 'decreasing';
    return 'stable';
  }

  // =============================================================================
  // 🔧 GESTIÓN DE CACHE
  // =============================================================================

  /**
   * Genera clave de cache para el reporte
   */
  private generateCacheKey(timeRange: TimeRange): string {
    const startStr = timeRange.start.toISOString();
    const endStr = timeRange.end.toISOString();
    return `report_${startStr}_${endStr}`;
  }

  /**
   * Obtiene reporte del cache si es válido
   */
  private getCachedReport(cacheKey: string): BasicSecurityReport | null {
    const cached = this.reportCache.get(cacheKey);
    if (!cached) return null;

    const ageMinutes = (Date.now() - cached.timestamp.getTime()) / (1000 * 60);
    if (ageMinutes > this.config.cacheTtlMinutes) {
      this.reportCache.delete(cacheKey);
      return null;
    }

    return cached.report;
  }

  /**
   * Guarda reporte en cache
   */
  private cacheReport(cacheKey: string, report: BasicSecurityReport): void {
    this.reportCache.set(cacheKey, {
      report,
      timestamp: new Date(),
    });

    // Limpiar cache si excede tamaño máximo
    if (this.reportCache.size > 100) {
      const oldestKey = this.reportCache.keys().next().value as string;
      if (oldestKey) {
        this.reportCache.delete(oldestKey);
      }
    }
  }

  /**
   * Configura limpieza periódica del cache
   */
  private setupCacheCleanup(): void {
    const cleanupInterval = 15 * 60 * 1000; // 15 minutos
    
    setInterval(() => {
      this.cleanupExpiredCache();
    }, cleanupInterval);
  }

  /**
   * Limpia entradas expiradas del cache
   */
  private cleanupExpiredCache(): void {
    const now = Date.now();
    const ttlMs = this.config.cacheTtlMinutes * 60 * 1000;
    
    for (const [key, cached] of this.reportCache.entries()) {
      if (now - cached.timestamp.getTime() > ttlMs) {
        this.reportCache.delete(key);
      }
    }
    
    console.debug('[SecurityReportingService] Cache cleanup completed', {
      remainingEntries: this.reportCache.size
    });
  }
}
