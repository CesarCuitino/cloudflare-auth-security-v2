/**
 * 🔄 SECURITY MODULE - SYNCHRONIZE EXTERNAL FEEDS USE CASE
 * Caso de uso para sincronizar feeds externos de threat intelligence
 */

import type { IExternalThreatFeedRepository, IThreatIntelligenceRepository } from '../../domain/interfaces/repository.interfaces';
import type { ExternalThreatFeedSnapshot, ThreatIndicatorSnapshot } from '../../domain/entities';
import { ThreatIndicatorEntity } from '../../domain/entities/threat-indicator.entity';
import type { ThreatIndicatorType, ThreatLevel } from '../../domain/types';

export interface ISynchronizeExternalFeedsUseCase {
  execute(): Promise<SynchronizationResult>;
  synchronizeFeed(feedId: string): Promise<FeedSynchronizationResult>;
}

export interface SynchronizationResult {
  totalFeeds: number;
  successfulFeeds: number;
  failedFeeds: number;
  totalIndicators: number;
  results: FeedSynchronizationResult[];
}

export interface FeedSynchronizationResult {
  feedId: string;
  feedName: string;
  success: boolean;
  indicatorsAdded: number;
  indicatorsUpdated: number;
  error?: string;
  duration: number;
}

export class SynchronizeExternalFeedsUseCase implements ISynchronizeExternalFeedsUseCase {
  
  constructor(
    private readonly externalFeedRepository: IExternalThreatFeedRepository,
    private readonly threatIntelligenceRepository: IThreatIntelligenceRepository,
    private readonly externalFeedService: IExternalFeedService
  ) {}

  /**
   * Ejecuta la sincronización de todos los feeds que necesitan actualización
   */
  async execute(): Promise<SynchronizationResult> {
    const startTime = Date.now();
    
    try {
      // 1. Obtener feeds que necesitan actualización
      const feedsDueForUpdate = await this.externalFeedRepository.findDueForUpdate();
      
      if (feedsDueForUpdate.length === 0) {
        return {
          totalFeeds: 0,
          successfulFeeds: 0,
          failedFeeds: 0,
          totalIndicators: 0,
          results: []
        };
      }

      // 2. Sincronizar cada feed en paralelo (con límite para evitar sobrecarga)
      const BATCH_SIZE = 3; // Máximo 3 feeds simultáneos
      const results: FeedSynchronizationResult[] = [];
      
      for (let i = 0; i < feedsDueForUpdate.length; i += BATCH_SIZE) {
        const batch = feedsDueForUpdate.slice(i, i + BATCH_SIZE);
        const batchPromises = batch.map(feed => this.synchronizeFeed(feed.id));
        const batchResults = await Promise.allSettled(batchPromises);
        
        // Procesar resultados del batch
        batchResults.forEach((result, index) => {
          if (result.status === 'fulfilled') {
            results.push(result.value);
          } else {
            // Error en la sincronización del feed
            const feed = batch[index];
            results.push({
              feedId: feed.id,
              feedName: feed.feedName,
              success: false,
              indicatorsAdded: 0,
              indicatorsUpdated: 0,
              error: result.reason?.message || 'Unknown error',
              duration: 0
            });
          }
        });
      }

      // 3. Calcular estadísticas finales
      const successfulFeeds = results.filter(r => r.success).length;
      const failedFeeds = results.filter(r => !r.success).length;
      const totalIndicators = results.reduce((sum, r) => sum + r.indicatorsAdded + r.indicatorsUpdated, 0);

      console.log(`Feed synchronization completed: ${successfulFeeds}/${feedsDueForUpdate.length} successful, ${totalIndicators} indicators processed`);

      return {
        totalFeeds: feedsDueForUpdate.length,
        successfulFeeds,
        failedFeeds,
        totalIndicators,
        results
      };

    } catch (error) {
      console.error('Error in feed synchronization:', error);
      throw new Error(`Feed synchronization failed: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  /**
   * Sincroniza un feed específico
   */
  async synchronizeFeed(feedId: string): Promise<FeedSynchronizationResult> {
    const startTime = Date.now();
    
    try {
      // 1. Obtener configuración del feed
      const feed = await this.externalFeedRepository.findById(feedId);
      if (!feed) {
        throw new Error(`Feed not found: ${feedId}`);
      }

      console.log(`Starting synchronization for feed: ${feed.feedName}`);

      // 2. Consultar datos del feed externo
      const externalData = await this.externalFeedService.fetchFeedData(feed);
      
      if (!externalData || externalData.length === 0) {
        console.warn(`No data received from feed: ${feed.feedName}`);
        await this.externalFeedRepository.updateLastUpdate(feedId, new Date(), true);
        
        return {
          feedId,
          feedName: feed.feedName,
          success: true,
          indicatorsAdded: 0,
          indicatorsUpdated: 0,
          duration: Date.now() - startTime
        };
      }

      // 3. Procesar y guardar indicadores
      let indicatorsAdded = 0;
      let indicatorsUpdated = 0;

      for (const externalIndicator of externalData) {
        try {
          // Usar el factory method de la entidad de dominio
          const newIndicator = ThreatIndicatorEntity.createFromExternalFeed(
            externalIndicator, 
            feed
          );
          
          // Verificar si el indicador ya existe
          const existingIndicators = await this.threatIntelligenceRepository.findThreatIndicators(
            newIndicator.toSnapshot().type, 
            true // solo activos
          );
          
          const existing = existingIndicators.find(i => i.value === newIndicator.toSnapshot().value);
          
          if (existing) {
            // Crear entidad del indicador existente y fusionar datos
            const existingEntity = ThreatIndicatorEntity.fromSnapshot(existing);
            existingEntity.mergeWithExternalData(newIndicator);
            
            // Actualizar indicador existente
            await this.threatIntelligenceRepository.updateThreatIndicator(
              existing.id, 
              existingEntity.toSnapshot()
            );
            indicatorsUpdated++;
          } else {
            // Crear nuevo indicador
            await this.threatIntelligenceRepository.saveThreatIndicator(newIndicator.toSnapshot());
            indicatorsAdded++;
          }
        } catch (indicatorError) {
          console.warn(`Error processing indicator from ${feed.feedName}:`, indicatorError);
          // Continuar con el siguiente indicador
        }
      }

      // 4. Actualizar estadísticas del feed
      await this.externalFeedRepository.incrementRecordCount(feedId, indicatorsAdded);
      await this.externalFeedRepository.updateLastUpdate(feedId, new Date(), true);

      const duration = Date.now() - startTime;
      console.log(`Feed ${feed.feedName} synchronized: +${indicatorsAdded} new, ~${indicatorsUpdated} updated (${duration}ms)`);

      return {
        feedId,
        feedName: feed.feedName,
        success: true,
        indicatorsAdded,
        indicatorsUpdated,
        duration
      };

    } catch (error) {
      // 5. Manejar errores y actualizar estado del feed
      const errorMessage = error instanceof Error ? error.message : 'Unknown error';
      console.error(`Error synchronizing feed ${feedId}:`, errorMessage);
      
      try {
        await this.externalFeedRepository.setError(feedId, errorMessage);
      } catch (updateError) {
        console.error('Failed to update feed error status:', updateError);
      }

      return {
        feedId,
        feedName: 'Unknown',
        success: false,
        indicatorsAdded: 0,
        indicatorsUpdated: 0,
        error: errorMessage,
        duration: Date.now() - startTime
      };
    }
  }

  // =============================================================================
  // 🔧 MÉTODOS AUXILIARES
  // =============================================================================
  // Nota: Los métodos auxiliares fueron movidos a las entidades de dominio
  // para seguir los principios de Clean Architecture
}

// =============================================================================
// 📡 INTERFAZ DE SERVICIO EXTERNO
// =============================================================================

export interface IExternalFeedService {
  fetchFeedData(feed: ExternalThreatFeedSnapshot): Promise<ExternalThreatIndicator[]>;
}

export interface ExternalThreatIndicator {
  value: string;
  confidence?: number;
  threatLevel?: ThreatLevel;
  description?: string;
  tags?: string[];
  expiresAt?: Date;
}
