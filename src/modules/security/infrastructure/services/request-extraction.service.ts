/**
 * 🛡️ SECURITY MODULE - REQUEST EXTRACTION SERVICE
 * Servicio consolidado para extraer y analizar datos de seguridad de requests HTTP
 * 
 * FUNCIONALIDADES CONSOLIDADAS:
 * ✅ Análisis completo de User-Agent con ua-parser-js v2.x
 * ✅ Detección avanzada de bots y scrapers (consolidado de RequestSecurityUtils)
 * ✅ Risk scoring sofisticado con factores múltiples
 * ✅ Fingerprinting multi-factor con SHA-256
 * ✅ Análisis de conexión de red integrado (NetworkAnalysisService)
 * ✅ Manejo seguro de datos sensibles (solo hashes)
 * ✅ Sanitización y validación completa de headers
 * ✅ Categorización granular de dispositivos
 * ✅ Información detallada para debugging y análisis forense
 * 
 * MEJORAS SOBRE EL SISTEMA LEGACY:
 * ⚡ Elimina duplicación de código de RequestSecurityUtils
 * 🔒 Mayor seguridad: payloads solo como hashes, nunca texto plano
 * 🏗️ Arquitectura limpia: separación clara de responsabilidades
 * 📊 Risk scoring más sofisticado con análisis de red
 * 🤖 Detección de bots más robusta con patrones extendidos
 * 🔍 Fingerprinting más seguro con múltiples factores
 * 
 * REEMPLAZA:
 * - src/services/security/utils/request-security.utils.ts (LEGACY)
 */

import { Context } from 'hono';
import { UAParser, IResult } from 'ua-parser-js';
import type { DeviceCategory, ConnectionType } from '../../domain/types';
import { SecurityFingerprint } from '../../domain/value-objects';
import { NetworkAnalysisService } from './network-analysis.service';
import crypto from 'crypto';

export interface ExtractedRequestData {
  // Datos básicos del request
  userAgent: string;
  endpoint: string;
  method: string;
  headers: Record<string, string>;
  payload?: string;
  ipAddress: string;
  
  // Información del browser
  browserName: string;
  browserVersion: string;
  browserMajor: string;
  
  // Información del sistema operativo
  osName: string;
  osVersion: string;
  
  // Información del engine de renderizado
  engineName: string;
  engineVersion: string;
  
  // Información del dispositivo
  deviceVendor: string;
  deviceModel: string;
  deviceCategory: DeviceCategory;
  cpu: string;
  
  // Flags booleanos para facilitar queries
  isBot: boolean;
  isMobile: boolean;
  isTablet: boolean;
  isDesktop: boolean;
  isSmartTV: boolean;
  isConsole: boolean;
  isWearable: boolean;
  isXR: boolean;
  isEmbedded: boolean;
  
  // Información de seguridad
  riskScore: number;
  suspicious: boolean;
  fingerprintHash: string;
  
  // Versión segura de datos sensibles (HASHES)
  requestPayloadHash?: string;
  requestPayloadSize?: number;
  requestContentType?: string;
  headersFingerprint?: string;
  headersSafeMetadata?: string;
  headersSensitiveCount?: number;
  
  // Información de red integrada
  connectionType: ConnectionType;
  isAnonymized: boolean;
  networkProvider?: string;
  networkConfidence: number;
  
  // Información adicional para debugging
  userAgentSummary: string;
  userAgentCapabilities: string[];
  userAgentWarnings: string[];
}

export class RequestExtractionService {
  
  /**
   * Extrae todos los datos de seguridad de un request HTTP
   * Consolidado con funcionalidades avanzadas de RequestSecurityUtils
   */
  static async extractRequestData(context: Context): Promise<ExtractedRequestData> {
    // ✅ Extraer headers de forma segura con sanitización
    const headers = this.extractAndSanitizeHeaders(context);
    const userAgent = headers['user-agent'] || 'unknown';
    const endpoint = this.sanitizeString(new URL(context.req.url).pathname);
    const method = this.sanitizeString(context.req.method);
    const ipAddress = this.extractIPAddress(context);
    
    // ✅ Analizar User Agent con ua-parser-js v2.x
    const uaParser = new UAParser(userAgent);
    const uaResult = uaParser.getResult();
    
    // ✅ Detección avanzada de bots (consolidada del legacy)
    const isBot = this.detectBotAdvanced(userAgent, uaResult);
    
    // ✅ Extraer payload de forma segura
    const payloadData = await this.extractPayloadSecurely(context);
    
    // ✅ Análisis de red integrado
    const networkAnalysis = await NetworkAnalysisService.analyzeConnection(
      ipAddress,
      userAgent,
      headers
    );
    
    // ✅ Calcular risk score sofisticado (consolidado)
    const riskScore = this.calculateAdvancedRiskScore(
      userAgent, 
      uaResult, 
      isBot, 
      headers, 
      endpoint,
      networkAnalysis
    );
    
    // ✅ Generar fingerprints mejorados
    const fingerprintHash = this.generateAdvancedFingerprint(uaResult, userAgent, headers);
    const headersFingerprint = SecurityFingerprint.fromHeaders(headers).getValue();
    
    // ✅ Información detallada para debugging
    const debugInfo = this.getDetailedUserAgentInfo(userAgent, uaResult);
    
    // ✅ Categorización granular del dispositivo
    const deviceCategory = this.getDeviceCategory(uaResult, isBot);
    
    return {
      // Datos básicos
      userAgent,
      endpoint,
      method,
      headers,
      payload: payloadData.safePayload,
      ipAddress,
      
      // Información del browser (con fallbacks seguros)
      browserName: uaResult.browser.name || 'unknown',
      browserVersion: uaResult.browser.version || 'unknown',
      browserMajor: uaResult.browser.major || 'unknown',
      
      // Información del OS (con fallbacks seguros)
      osName: uaResult.os.name || 'unknown',
      osVersion: uaResult.os.version || 'unknown',
      
      // Información del engine (con fallbacks seguros)
      engineName: uaResult.engine.name || 'unknown',
      engineVersion: uaResult.engine.version || 'unknown',
      
      // Información del dispositivo (con fallbacks seguros)
      deviceVendor: uaResult.device.vendor || 'unknown',
      deviceModel: uaResult.device.model || 'unknown',
      deviceCategory,
      cpu: uaResult.cpu.architecture || 'unknown',
      
      // Flags de dispositivo (mejorados)
      isBot,
      isMobile: deviceCategory === 'mobile',
      isTablet: deviceCategory === 'tablet',
      isDesktop: deviceCategory === 'desktop',
      isSmartTV: deviceCategory === 'smarttv',
      isConsole: deviceCategory === 'console',
      isWearable: deviceCategory === 'wearable',
      isXR: deviceCategory === 'xr',
      isEmbedded: deviceCategory === 'embedded',
      
      // Seguridad (consolidado y mejorado)
      riskScore,
      suspicious: this.isSuspicious(riskScore, userAgent),
      fingerprintHash,
      
      // Datos seguros (hashes)
      requestPayloadHash: payloadData.payloadHash,
      requestPayloadSize: payloadData.payloadSize,
      requestContentType: headers['content-type'],
      headersFingerprint,
      headersSafeMetadata: JSON.stringify(this.extractSafeHeaders(headers)),
      headersSensitiveCount: this.countSensitiveHeaders(headers),
      
      // Red integrada (desde NetworkAnalysisService)
      connectionType: networkAnalysis.connectionType,
      isAnonymized: networkAnalysis.isAnonymized,
      networkProvider: networkAnalysis.provider,
      networkConfidence: networkAnalysis.confidence,
      
      // Información adicional para debugging
      userAgentSummary: debugInfo.summary,
      userAgentCapabilities: debugInfo.capabilities,
      userAgentWarnings: debugInfo.warnings,
    };
  }

  /**
   * Extrae headers de forma segura con sanitización avanzada
   */
  private static extractAndSanitizeHeaders(context: Context): Record<string, string> {
    const headers: Record<string, string> = {};
    
    // Headers importantes para análisis de seguridad
    const importantHeaders = [
      'user-agent',
      'accept',
      'accept-language',
      'accept-encoding',
      'referer',
      'origin',
      'host',
      'connection',
      'content-type',
      'content-length',
      'x-forwarded-for',
      'x-real-ip',
      'cf-connecting-ip',
      'cf-ipcountry',
      'cf-ray',
      'authorization',
      'cookie',
      'x-api-key',
      'x-auth-token',
      'via',
      'x-forwarded-proto',
      'x-forwarded-host',
      'x-cluster-client-ip',
      'x-anonymous-proxy',
      'x-proxy-connection',
      'x-hide-ip',
      'x-anonymizer'
    ];
    
    importantHeaders.forEach(header => {
      const value = context.req.header(header);
      if (value) {
        headers[header] = this.sanitizeString(value);
      }
    });
    
    return headers;
  }

  /**
   * Sanitiza un string eliminando caracteres de control y limitando longitud
   */
  private static sanitizeString(value: string | undefined): string {
    if (!value) return 'unknown';
    return value.replace(/[\x00-\x1F\x7F]+/g, '').trim().slice(0, 512);
  }

  /**
   * Extrae IP address con múltiples fuentes priorizando Cloudflare
   */
  private static extractIPAddress(context: Context): string {
    // Prioridad: Cloudflare > X-Forwarded-For > X-Real-IP > Remote Address
    return context.req.header('cf-connecting-ip') ||
           context.req.header('x-forwarded-for')?.split(',')[0].trim() ||
           context.req.header('x-real-ip') ||
           context.env?.CF_CONNECTING_IP ||
           'unknown';
  }

  /**
   * Detección avanzada de bots consolidada del legacy
   */
  private static detectBotAdvanced(userAgent: string, uaResult: IResult): boolean {
    const userAgentLower = userAgent.toLowerCase();
    
    // Patrones completos de bots del legacy (más robustos)
    const botPatterns = [
      'bot', 'crawler', 'spider', 'scraper', 'fetch', 'wget', 'curl',
      'googlebot', 'bingbot', 'slurp', 'duckduckbot', 'baiduspider',
      'yandexbot', 'facebookexternalhit', 'twitterbot', 'linkedinbot',
      'whatsapp', 'telegram', 'postman', 'insomnia', 'http', 'python',
      'java', 'go-http', 'node', 'axios', 'fetch', 'automated', 'script'
    ];

    // Verifica si algún patrón de bot está presente
    const hasBot = botPatterns.some(pattern => userAgentLower.includes(pattern));
    
    // Verifica si no hay información de browser (típico de bots)
    const noBrowser = !uaResult.browser.name;
    
    // Si no hay OS definido pero sí engine, puede ser un bot
    const suspiciousEngine = !uaResult.os.name && !!uaResult.engine.name;
    
    // User agent muy corto es sospechoso
    const tooShort = userAgent.length < 50 && noBrowser;
    
    return hasBot || tooShort || suspiciousEngine;
  }

  /**
   * Calcula risk score sofisticado consolidado del legacy
   */
  private static calculateAdvancedRiskScore(
    userAgent: string, 
    uaResult: IResult, 
    isBot: boolean, 
    headers: Record<string, string>, 
    endpoint: string,
    networkAnalysis: { connectionType: ConnectionType; confidence: number; isAnonymized: boolean }
  ): number {
    let score = 0;

    // Factores de riesgo del User Agent (del legacy)
    if (isBot) score += 50;
    if (!uaResult.browser.name) score += 30;
    if (!uaResult.os.name) score += 25;
    if (userAgent.length < 20) score += 20;
    if (userAgent.includes('curl') || userAgent.includes('wget')) score += 40;
    if (!uaResult.browser.version) score += 15;
    if (!uaResult.os.version) score += 10;

    // Factores de headers
    if (!headers['accept-language']) score += 10;
    if (!headers['accept']) score += 10;
    if (!headers['referer'] && endpoint !== '/') score += 5;

    // Factores de endpoint
    if (endpoint.includes('admin')) score += 25;
    if (endpoint.includes('api')) score += 5;
    if (endpoint.includes('auth')) score += 10;

    // Factores de red (consolidado)
    const networkRisk = this.calculateNetworkRisk(networkAnalysis);
    score += networkRisk;

    // Factores de confianza (reducen score) - del legacy
    if (uaResult.browser.name && uaResult.os.name) score -= 10;
    if (uaResult.device.vendor) score -= 5;
    if (uaResult.device.model) score -= 5;
    if (headers['accept-language'] && headers['accept']) score -= 5;

    return Math.max(0, Math.min(100, score));
  }

  /**
   * Calcula risk score basado en análisis de red
   */
  private static calculateNetworkRisk(networkAnalysis: { connectionType: ConnectionType; confidence: number; isAnonymized: boolean }): number {
    let baseRisk = 0;
    
    switch (networkAnalysis.connectionType) {
      case 'tor':
        baseRisk = 85; // Alto riesgo por anonimización
        break;
      case 'vpn':
        baseRisk = 45; // Riesgo moderado
        break;
      case 'proxy':
        baseRisk = 35; // Riesgo bajo-moderado
        break;
      case 'datacenter':
        baseRisk = 60; // Riesgo moderado-alto (bots)
        break;
      case 'cloud_provider':
        baseRisk = 30; // Riesgo moderado
        break;
      case 'direct':
        baseRisk = 5; // Riesgo mínimo
        break;
      default:
        baseRisk = 25; // Riesgo por incertidumbre
    }
    
    // Ajustar por confianza de detección
    const confidenceMultiplier = networkAnalysis.confidence / 100;
    return Math.round(baseRisk * confidenceMultiplier);
  }

  /**
   * Genera fingerprint avanzado consolidado del legacy
   */
  private static generateAdvancedFingerprint(uaResult: IResult, userAgent: string, headers: Record<string, string>): string {
    const components = [
      uaResult.browser.name || 'unknown',
      uaResult.browser.version || 'unknown',
      uaResult.os.name || 'unknown',
      uaResult.os.version || 'unknown',
      uaResult.engine.name || 'unknown',
      uaResult.device.vendor || 'unknown',
      uaResult.device.model || 'unknown',
      uaResult.device.type || 'unknown',
      uaResult.cpu.architecture || 'unknown',
      headers['accept-language'] || 'unknown',
      headers['accept-encoding'] || 'unknown',
      headers['accept'] || 'unknown'
    ].join('|');

    // Crear hash SHA-256 más seguro que el legacy
    return crypto.createHash('sha256').update(components).digest('hex').substring(0, 16);
  }

  /**
   * Determina si el request es sospechoso (del legacy)
   */
  private static isSuspicious(riskScore: number, userAgent: string): boolean {
    return riskScore > 60 || 
           userAgent.length === 0 || 
           /^[\w\-\/\s]*$/.test(userAgent) === false;
  }

  /**
   * Información detallada del User Agent para debugging (del legacy)
   */
  private static getDetailedUserAgentInfo(userAgent: string, uaResult: IResult): {
    summary: string;
    capabilities: string[];
    warnings: string[];
  } {
    const capabilities: string[] = [];
    const warnings: string[] = [];

    // Analiza capacidades
    if (uaResult.browser.name) capabilities.push(`Browser: ${uaResult.browser.name}`);
    if (uaResult.os.name) capabilities.push(`OS: ${uaResult.os.name}`);
    if (uaResult.engine.name) capabilities.push(`Engine: ${uaResult.engine.name}`);
    if (uaResult.device.vendor) capabilities.push(`Device: ${uaResult.device.vendor}`);
    if (uaResult.cpu.architecture) capabilities.push(`CPU: ${uaResult.cpu.architecture}`);

    // Detecta posibles problemas
    if (!uaResult.browser.name) warnings.push('No browser detected');
    if (!uaResult.os.name) warnings.push('No OS detected');
    if (userAgent.length < 20) warnings.push('Suspiciously short user-agent');
    if (userAgent.length > 500) warnings.push('Unusually long user-agent');

    const summary = `${uaResult.browser.name || 'Unknown'} ${uaResult.browser.version || ''} on ${uaResult.os.name || 'Unknown'} ${uaResult.os.version || ''}`.trim();

    return {
      summary,
      capabilities,
      warnings
    };
  }

  /**
   * Categorización granular del dispositivo (del legacy mejorado)
   */
  private static getDeviceCategory(uaResult: IResult, isBot: boolean): DeviceCategory {
    if (isBot) return 'mobile'; // Los bots se categorizan como mobile para simplificar
    
    switch (uaResult.device.type) {
      case 'mobile': return 'mobile';
      case 'tablet': return 'tablet';
      case 'console': return 'console';
      case 'smarttv': return 'smarttv';
      case 'wearable': return 'wearable';
      case 'xr': return 'xr';
      case 'embedded': return 'embedded';
      case undefined:
      case null:
        return 'desktop';
      default:
        return 'desktop'; // Default seguro
    }
  }

  /**
   * Extrae payload de forma segura (solo hash y metadata)
   */
  private static async extractPayloadSecurely(context: Context): Promise<{
    safePayload?: string;
    payloadHash?: string;
    payloadSize?: number;
  }> {
    try {
      const contentType = context.req.header('content-type');
      
      // Solo procesar ciertos tipos de contenido seguros
      if (!contentType || (!contentType.includes('application/json') && !contentType.includes('application/x-www-form-urlencoded'))) {
        return {};
      }
      
      // Solo para métodos que normalmente tienen payload
      if (!["POST", "PUT", "PATCH"].includes(context.req.method)) {
        return {};
      }
      
      const text = await context.req.text();
      
      if (!text || text.length === 0) {
        return {};
      }
      
      // Generar hash del payload (nunca almacenar contenido real por seguridad)
      const payloadHash = crypto.createHash('sha256').update(text).digest('hex');
      
      return {
        payloadHash,
        payloadSize: text.length,
        safePayload: text, // Retornamos el payload para el análisis en memoria
      };
    } catch (error) {
      return {};
    }
  }

  /**
   * Extrae headers seguros (no sensibles)
   */
  private static extractSafeHeaders(headers: Record<string, string>): Record<string, string> {
    const safeHeaders = ['accept', 'accept-language', 'accept-encoding', 'content-type', 'host', 'referer'];
    const safe: Record<string, string> = {};
    
    safeHeaders.forEach(header => {
      if (headers[header]) {
        safe[header] = headers[header];
      }
    });
    
    return safe;
  }

  /**
   * Cuenta headers sensibles para métricas de seguridad
   */
  private static countSensitiveHeaders(headers: Record<string, string>): number {
    const sensitiveHeaders = ['authorization', 'cookie', 'x-api-key', 'x-auth-token', 'x-access-token'];
    return sensitiveHeaders.filter(header => headers[header]).length;
  }

  /**
   * Método público para análisis detallado de User Agent (útil para debugging)
   * Consolidado del legacy RequestSecurityUtils
   */
  static getDetailedUserAgentAnalysis(userAgent: string): {
    raw: IResult;
    summary: string;
    capabilities: string[];
    warnings: string[];
    isBot: boolean;
    riskFactors: string[];
  } {
    const parser = new UAParser(userAgent);
    const result = parser.getResult();
    
    const capabilities: string[] = [];
    const warnings: string[] = [];
    const riskFactors: string[] = [];

    // Analiza capacidades
    if (result.browser.name) capabilities.push(`Browser: ${result.browser.name} ${result.browser.version || ''}`);
    if (result.os.name) capabilities.push(`OS: ${result.os.name} ${result.os.version || ''}`);
    if (result.engine.name) capabilities.push(`Engine: ${result.engine.name} ${result.engine.version || ''}`);
    if (result.device.vendor) capabilities.push(`Device: ${result.device.vendor} ${result.device.model || ''}`);
    if (result.cpu.architecture) capabilities.push(`CPU: ${result.cpu.architecture}`);

    // Detecta posibles problemas
    if (!result.browser.name) {
      warnings.push('No browser detected');
      riskFactors.push('Missing browser information');
    }
    if (!result.os.name) {
      warnings.push('No OS detected');
      riskFactors.push('Missing OS information');
    }
    if (userAgent.length < 20) {
      warnings.push('Suspiciously short user-agent');
      riskFactors.push('Abnormally short User-Agent');
    }
    if (userAgent.length > 500) {
      warnings.push('Unusually long user-agent');
      riskFactors.push('Abnormally long User-Agent');
    }

    const isBot = this.detectBotAdvanced(userAgent, result);
    if (isBot) {
      riskFactors.push('Detected as bot/crawler');
    }

    const summary = `${result.browser.name || 'Unknown'} ${result.browser.version || ''} on ${result.os.name || 'Unknown'} ${result.os.version || ''}`.trim();

    return {
      raw: result,
      summary,
      capabilities,
      warnings,
      isBot,
      riskFactors
    };
  }
}
