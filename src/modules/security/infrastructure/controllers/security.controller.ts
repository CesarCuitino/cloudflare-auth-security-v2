/**
 * 🛡️ SECURITY MODULE - SECURITY CONTROLLER
 * Controlador HTTP para endpoints relacionados con seguridad
 */

import type { Context } from 'hono';
import type { SecurityUseCases } from '../../application/security.use-cases';
import { BaseController } from '../../../../shared/base-controller';

export class SecurityController extends BaseController {
  
  constructor(
    private securityUseCases: SecurityUseCases
  ) {
    super();
  }

  /**
   * GET /security/blocked-ips
   * Obtiene la lista de IPs bloqueadas
   */
  async getBlockedIPs(c: Context) {
    try {
      const query = c.req.query();
      
      const request = {
        filters: {
          severity: query.severity ? query.severity.split(',') : undefined,
          blockType: query.blockType as 'temporary' | 'permanent' | undefined,
          isExpired: query.isExpired ? query.isExpired === 'true' : undefined,
        },
        pagination: {
          page: parseInt(query.page || '1'),
          limit: parseInt(query.limit || '50'),
        },
        sortBy: query.sortBy as any,
        sortOrder: query.sortOrder as 'asc' | 'desc',
      };

      const result = await this.securityUseCases.getBlockedIPs(request);
      
      return c.json({ success: true, data: result });

    } catch (error) {
      const errorResponse = await this.handleControllerError(error, 'Failed to get blocked IPs');
      return c.json(errorResponse, 500);
    }
  }

  /**
   * POST /security/block-ip
   * Bloquea una IP maliciosa
   */
  async blockIP(c: Context) {
    try {
      const body = await c.req.json();
      
      const result = await this.securityUseCases.blockMaliciousIP(body);
      
      return c.json({ success: true, data: result }, 201);

    } catch (error) {
      const errorResponse = await this.handleControllerError(error, 'Failed to block IP');
      return c.json(errorResponse, 500);
    }
  }

  /**
   * DELETE /security/block-ip/:ip
   * Desbloquea una IP
   */
  async unblockIP(c: Context) {
    try {
      const ipAddress = c.req.param('ip');
      const body = await c.req.json();
      
      const request = {
        ipAddress,
        reason: body.reason,
        analyst: body.analyst,
      };

      const result = await this.securityUseCases.unblockIP(request);
      
      return c.json({ success: true, data: result });

    } catch (error) {
      const errorResponse = await this.handleControllerError(error, 'Failed to unblock IP');
      return c.json(errorResponse, 500);
    }
  }

  /**
   * POST /security/analyze-patterns
   * Analiza patrones de seguridad
   */
  async analyzePatterns(c: Context) {
    try {
      const body = await c.req.json();
      
      const result = await this.securityUseCases.analyzeSecurityPatterns(body);
      
      return c.json({ success: true, data: result });

    } catch (error) {
      const errorResponse = await this.handleControllerError(error, 'Failed to analyze patterns');
      return c.json(errorResponse, 500);
    }
  }

  /**
   * POST /security/detect-threat
   * Detecta amenazas en un request
   */
  async detectThreat(c: Context) {
    try {
      const body = await c.req.json();
      
      const result = await this.securityUseCases.detectThreat(body);
      
      return c.json({ success: true, data: result });

    } catch (error) {
      const errorResponse = await this.handleControllerError(error, 'Failed to detect threat');
      return c.json(errorResponse, 500);
    }
  }

  /**
   * POST /security/cleanup-expired
   * Limpia bloqueos expirados
   */
  async cleanupExpiredBlocks(c: Context) {
    try {
      await this.securityUseCases.cleanupExpiredBlocks();
      
      return c.json({ success: true, data: { message: 'Expired blocks cleaned up successfully' } });

    } catch (error) {
      const errorResponse = await this.handleControllerError(error, 'Failed to cleanup expired blocks');
      return c.json(errorResponse, 500);
    }
  }
}
