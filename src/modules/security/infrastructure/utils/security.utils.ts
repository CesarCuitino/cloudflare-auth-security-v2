/**
 * 🛡️ SECURITY MODULE - SECURITY UTILITIES
 * Utilidades comunes para el módulo de seguridad
 */

import { createHash } from 'crypto';

/**
 * Genera un hash de fingerprint único para un request
 */
export function generateRequestFingerprint(data: {
  ipAddress: string;
  userAgent: string;
  endpoint: string;
  headers?: Record<string, string>;
}): string {
  const fingerprintData = {
    ip: data.ipAddress,
    ua: data.userAgent,
    endpoint: data.endpoint,
    // Incluir headers relevantes para fingerprinting
    acceptLanguage: data.headers?.['accept-language'] || '',
    acceptEncoding: data.headers?.['accept-encoding'] || '',
    connection: data.headers?.['connection'] || '',
  };

  const dataString = JSON.stringify(fingerprintData);
  return createHash('sha256').update(dataString).digest('hex');
}

/**
 * Normaliza una IP address removiendo espacios y convirtiendo a lowercase
 */
export function normalizeIPAddress(ip: string): string {
  return ip.trim().toLowerCase();
}

/**
 * Verifica si una IP address es válida
 */
export function isValidIPAddress(ip: string): boolean {
  const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
  const ipv6Regex = /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/;
  
  return ipv4Regex.test(ip) || ipv6Regex.test(ip);
}

/**
 * Verifica si una IP address es privada/local
 */
export function isPrivateIPAddress(ip: string): boolean {
  const privateRanges = [
    /^10\./,                    // 10.0.0.0/8
    /^172\.(1[6-9]|2[0-9]|3[0-1])\./,  // 172.16.0.0/12
    /^192\.168\./,              // 192.168.0.0/16
    /^127\./,                   // 127.0.0.0/8 (localhost)
    /^::1$/,                    // IPv6 localhost
    /^fe80:/,                   // IPv6 link-local
  ];

  return privateRanges.some(range => range.test(ip));
}

/**
 * Genera un ID único para eventos de seguridad
 */
export function generateSecurityEventId(): string {
  const timestamp = Date.now();
  const random = Math.random().toString(36).substr(2, 9);
  return `sec_${timestamp}_${random}`;
}

/**
 * Calcula el score de riesgo basado en múltiples factores
 */
export function calculateRiskScore(factors: {
  threatLevel: string;
  attackTypes: string[];
  ipReputation?: number;
  frequencyScore?: number;
  contextScore?: number;
}): number {
  let score = 0;

  // Score base por nivel de amenaza
  const threatScores: Record<string, number> = {
    low: 10,
    medium: 25,
    high: 50,
    critical: 75,
  };
  score += threatScores[factors.threatLevel] || 0;

  // Score por tipos de ataque
  score += factors.attackTypes.length * 5;

  // Score por reputación de IP (si disponible)
  if (factors.ipReputation !== undefined) {
    score += (100 - factors.ipReputation) * 0.3; // Invertir: baja reputación = alto riesgo
  }

  // Score por frecuencia de requests
  if (factors.frequencyScore !== undefined) {
    score += factors.frequencyScore;
  }

  // Score por contexto
  if (factors.contextScore !== undefined) {
    score += factors.contextScore;
  }

  // Normalizar a escala 0-100
  return Math.min(100, Math.max(0, score));
}

/**
 * Extrae información del User Agent
 */
export function parseUserAgent(userAgent: string): {
  browser?: string;
  os?: string;
  device?: string;
  isBot: boolean;
  isSuspicious: boolean;
} {
  const ua = userAgent.toLowerCase();

  // Detectar bots
  const botIndicators = ['bot', 'crawler', 'spider', 'scraper', 'wget', 'curl'];
  const isBot = botIndicators.some(indicator => ua.includes(indicator));

  // Detectar user agents sospechosos
  const suspiciousIndicators = ['python', 'java', 'perl', 'php/', 'libwww'];
  const isSuspicious = suspiciousIndicators.some(indicator => ua.includes(indicator)) && !isBot;

  // Extraer browser básico
  let browser = 'unknown';
  if (ua.includes('chrome')) browser = 'chrome';
  else if (ua.includes('firefox')) browser = 'firefox';
  else if (ua.includes('safari')) browser = 'safari';
  else if (ua.includes('edge')) browser = 'edge';

  // Extraer OS básico
  let os = 'unknown';
  if (ua.includes('windows')) os = 'windows';
  else if (ua.includes('mac')) os = 'macos';
  else if (ua.includes('linux')) os = 'linux';
  else if (ua.includes('android')) os = 'android';
  else if (ua.includes('ios')) os = 'ios';

  return { browser, os, isBot, isSuspicious };
}

/**
 * Sanitiza datos para logging seguro
 */
export function sanitizeForLogging(data: any): any {
  const sensitiveFields = ['password', 'token', 'secret', 'key', 'authorization'];
  
  if (typeof data !== 'object' || data === null) {
    return data;
  }

  const sanitized = { ...data };
  
  for (const field of sensitiveFields) {
    if (field in sanitized) {
      sanitized[field] = '[REDACTED]';
    }
  }

  return sanitized;
}

/**
 * Convierte timestamp a formato legible
 */
export function formatTimestamp(timestamp: number | Date): string {
  const date = timestamp instanceof Date ? timestamp : new Date(timestamp);
  return date.toISOString();
}

/**
 * Calcula la diferencia de tiempo en milisegundos
 */
export function getTimeDifferenceMs(start: number, end?: number): number {
  const endTime = end || Date.now();
  return endTime - start;
}
