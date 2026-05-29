/**
 * 🌐 SECURITY MODULE - EXTERNAL FEED SERVICE
 * Servicio para consultar feeds externos de threat intelligence
 */

import type { IExternalFeedService, ExternalThreatIndicator } from '../use-cases/synchronize-external-feeds.use-case';
import type { ExternalThreatFeedSnapshot } from '../../domain/entities';

export class ExternalFeedService implements IExternalFeedService {

  /**
   * Obtiene datos de un feed externo según su tipo y configuración
   */
  async fetchFeedData(feed: ExternalThreatFeedSnapshot): Promise<ExternalThreatIndicator[]> {
    try {
      console.log(`Fetching data from feed: ${feed.feedName} (${feed.feedType})`);

      switch (feed.feedType) {
        case 'ip_reputation':
          return await this.fetchIPReputationData(feed);
        
        case 'malware_hash':
          return await this.fetchMalwareHashData(feed);
        
        case 'domain_blacklist':
          return await this.fetchDomainBlacklistData(feed);
        
        case 'url_blacklist':
          return await this.fetchURLBlacklistData(feed);
        
        case 'email_blacklist':
          return await this.fetchEmailBlacklistData(feed);
        
        default:
          console.warn(`Unsupported feed type: ${feed.feedType}`);
          return [];
      }
    } catch (error) {
      console.error(`Error fetching data from feed ${feed.feedName}:`, error);
      throw new Error(`Failed to fetch feed data: ${error instanceof Error ? error.message : 'Unknown error'}`);
    }
  }

  // =============================================================================
  // 🎯 IMPLEMENTACIONES ESPECÍFICAS POR TIPO DE FEED
  // =============================================================================

  /**
   * Consulta feeds de reputación de IPs (AbuseIPDB, VirusTotal, etc.)
   */
  private async fetchIPReputationData(feed: any): Promise<ExternalThreatIndicator[]> {
    // Ejemplo de implementación para AbuseIPDB
    if (feed.feedName.toLowerCase().includes('abuseipdb')) {
      return await this.fetchAbuseIPDBData(feed);
    }
    
    // Ejemplo de implementación para VirusTotal
    if (feed.feedName.toLowerCase().includes('virustotal')) {
      return await this.fetchVirusTotalIPData(feed);
    }

    // Implementación genérica para feeds de IP
    return await this.fetchGenericIPFeed(feed);
  }

  /**
   * Consulta feeds de hashes de malware
   */
  private async fetchMalwareHashData(feed: any): Promise<ExternalThreatIndicator[]> {
    // Por seguridad, limitar el número de hashes consultados
    const MAX_HASHES = 1000;
    
    try {
      const response = await this.makeAPIRequest(feed, {
        limit: MAX_HASHES,
        format: 'json'
      });

      if (!response.hashes) {
        return [];
      }

      return response.hashes.map((hash: any) => ({
        value: hash.hash,
        confidence: hash.detection_ratio ? Math.min(100, hash.detection_ratio * 10) : 75,
        threatLevel: this.mapDetectionToThreatLevel(hash.detection_ratio),
        description: `Malware hash from ${feed.feedName}`,
        tags: ['malware', 'hash', ...(hash.tags || [])],
        expiresAt: hash.expires_at ? new Date(hash.expires_at) : undefined
      }));
    } catch (error) {
      console.error(`Error fetching malware hash data from ${feed.feedName}:`, error);
      return [];
    }
  }

  /**
   * Consulta feeds de dominios maliciosos
   */
  private async fetchDomainBlacklistData(feed: any): Promise<ExternalThreatIndicator[]> {
    try {
      const response = await this.makeAPIRequest(feed);
      
      if (!response.domains && !response.data) {
        return [];
      }

      const domains = response.domains || response.data || [];
      
      return domains.map((domain: any) => ({
        value: typeof domain === 'string' ? domain : domain.domain,
        confidence: domain.confidence || 80,
        threatLevel: domain.threat_level || 'medium',
        description: domain.description || `Malicious domain from ${feed.feedName}`,
        tags: ['domain', 'blacklist', ...(domain.categories || [])],
        expiresAt: domain.expires_at ? new Date(domain.expires_at) : undefined
      }));
    } catch (error) {
      console.error(`Error fetching domain blacklist from ${feed.feedName}:`, error);
      return [];
    }
  }

  /**
   * Consulta feeds de URLs maliciosas
   */
  private async fetchURLBlacklistData(feed: any): Promise<ExternalThreatIndicator[]> {
    try {
      const response = await this.makeAPIRequest(feed);
      
      if (!response.urls && !response.data) {
        return [];
      }

      const urls = response.urls || response.data || [];
      
      return urls.map((url: any) => ({
        value: typeof url === 'string' ? url : url.url,
        confidence: url.confidence || 75,
        threatLevel: url.threat_level || 'medium',
        description: url.description || `Malicious URL from ${feed.feedName}`,
        tags: ['url', 'blacklist', ...(url.categories || [])],
        expiresAt: url.expires_at ? new Date(url.expires_at) : undefined
      }));
    } catch (error) {
      console.error(`Error fetching URL blacklist from ${feed.feedName}:`, error);
      return [];
    }
  }

  /**
   * Consulta feeds de emails maliciosos
   */
  private async fetchEmailBlacklistData(feed: any): Promise<ExternalThreatIndicator[]> {
    try {
      const response = await this.makeAPIRequest(feed);
      
      if (!response.emails && !response.data) {
        return [];
      }

      const emails = response.emails || response.data || [];
      
      return emails.map((email: any) => ({
        value: typeof email === 'string' ? email : email.email,
        confidence: email.confidence || 70,
        threatLevel: email.threat_level || 'medium',
        description: email.description || `Malicious email from ${feed.feedName}`,
        tags: ['email', 'blacklist', ...(email.categories || [])],
        expiresAt: email.expires_at ? new Date(email.expires_at) : undefined
      }));
    } catch (error) {
      console.error(`Error fetching email blacklist from ${feed.feedName}:`, error);
      return [];
    }
  }

  // =============================================================================
  // 🔧 IMPLEMENTACIONES ESPECÍFICAS DE PROVEEDORES
  // =============================================================================

  /**
   * Consulta datos de AbuseIPDB
   */
  private async fetchAbuseIPDBData(feed: any): Promise<ExternalThreatIndicator[]> {
    if (!feed.apiKey) {
      throw new Error('AbuseIPDB API key not configured');
    }

    try {
      const response = await fetch('https://api.abuseipdb.com/api/v2/blacklist', {
        method: 'GET',
        headers: {
          'Key': feed.apiKey,
          'Accept': 'application/json'
        }
      });

      if (!response.ok) {
        throw new Error(`AbuseIPDB API error: ${response.status}`);
      }

      const data = await response.json() as any;
      
      if (!data.data) {
        return [];
      }

      return data.data.map((item: any) => ({
        value: item.ipAddress,
        confidence: Math.min(100, item.abuseConfidencePercentage),
        threatLevel: this.mapAbuseConfidenceToThreatLevel(item.abuseConfidencePercentage),
        description: `Abusive IP reported ${item.totalReports} times`,
        tags: ['abuse', 'ip', item.countryCode?.toLowerCase()].filter(Boolean),
        expiresAt: undefined // AbuseIPDB no proporciona expiración
      }));
    } catch (error) {
      console.error('Error fetching AbuseIPDB data:', error);
      throw error;
    }
  }

  /**
   * Consulta datos de VirusTotal (IPs)
   */
  private async fetchVirusTotalIPData(feed: any): Promise<ExternalThreatIndicator[]> {
    if (!feed.apiKey) {
      throw new Error('VirusTotal API key not configured');
    }

    // Nota: VirusTotal requiere consultas por IP específica, no tiene un feed masivo
    // Esta es una implementación de ejemplo que podría extenderse
    console.warn('VirusTotal IP feed requires specific IP queries - returning empty for now');
    return [];
  }

  /**
   * Implementación genérica para feeds de IP
   */
  private async fetchGenericIPFeed(feed: any): Promise<ExternalThreatIndicator[]> {
    try {
      const response = await this.makeAPIRequest(feed);
      
      if (!response.ips && !response.data && !Array.isArray(response)) {
        return [];
      }

      const ips = response.ips || response.data || response;
      
      return ips.map((ip: any) => ({
        value: typeof ip === 'string' ? ip : ip.ip,
        confidence: ip.confidence || 60,
        threatLevel: ip.threat_level || 'medium',
        description: ip.description || `Malicious IP from ${feed.feedName}`,
        tags: ['ip', 'generic_feed', ...(ip.tags || [])],
        expiresAt: ip.expires_at ? new Date(ip.expires_at) : undefined
      }));
    } catch (error) {
      console.error(`Error fetching generic IP feed from ${feed.feedName}:`, error);
      return [];
    }
  }

  // =============================================================================
  // 🛠️ MÉTODOS AUXILIARES
  // =============================================================================

  /**
   * Realiza una petición HTTP genérica a un feed
   */
  private async makeAPIRequest(feed: any, params: Record<string, any> = {}): Promise<any> {
    if (!feed.feedUrl) {
      throw new Error(`Feed URL not configured for ${feed.feedName}`);
    }

    // Construir URL con parámetros
    const url = new URL(feed.feedUrl);
    Object.entries(params).forEach(([key, value]) => {
      url.searchParams.set(key, String(value));
    });

    // Preparar headers
    const headers: Record<string, string> = {
      'Accept': 'application/json',
      'User-Agent': 'CloudflareAuth-ThreatIntelligence/1.0'
    };

    // Agregar API key si está configurada
    if (feed.apiKey) {
      headers['Authorization'] = `Bearer ${feed.apiKey}`;
      // Algunos feeds usan headers diferentes
      headers['X-API-Key'] = feed.apiKey;
    }

    const response = await fetch(url.toString(), {
      method: 'GET',
      headers
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}: ${response.statusText}`);
    }

    const contentType = response.headers.get('content-type');
    
    if (contentType?.includes('application/json')) {
      return await response.json();
    } else if (contentType?.includes('text/plain')) {
      // Algunos feeds devuelven texto plano (una IP por línea)
      const text = await response.text();
      return text.split('\n').filter(line => line.trim()).map(ip => ({ ip: ip.trim() }));
    } else {
      throw new Error(`Unsupported content type: ${contentType}`);
    }
  }

  /**
   * Mapea ratio de detección a nivel de amenaza
   */
  private mapDetectionToThreatLevel(detectionRatio: number): 'low' | 'medium' | 'high' | 'critical' {
    if (!detectionRatio) return 'medium';
    
    if (detectionRatio >= 0.8) return 'critical';
    if (detectionRatio >= 0.6) return 'high';
    if (detectionRatio >= 0.3) return 'medium';
    return 'low';
  }

  /**
   * Mapea confianza de AbuseIPDB a nivel de amenaza
   */
  private mapAbuseConfidenceToThreatLevel(confidence: number): 'low' | 'medium' | 'high' | 'critical' {
    if (confidence >= 90) return 'critical';
    if (confidence >= 70) return 'high';
    if (confidence >= 40) return 'medium';
    return 'low';
  }
}
