/**
 * 🛡️ SECURITY MODULE - SECURITY EVENT ENTITY
 * Entidad de dominio para eventos de seguridad
 */

import type { EventType, ThreatLevel, DeviceCategory, ConnectionType, EventCategory, EventOutcome } from '../types';
import { IPAddress } from '../value-objects/ip-address.vo';
import { ThreatScore } from '../value-objects/threat-score.vo';
import { SecurityFingerprint } from '../value-objects/security-fingerprint.vo';
import { EVENT_OUTCOMES } from '../constants';
import { IdValue } from '@/shared/domain/shared.value-objects';
// Interfaz para la creación de eventos de seguridad
export interface SecurityEventProps {
  id?: string;
  eventType: EventType;
  eventCategory?: EventCategory;
  outcome: EventOutcome;
  ipAddress: IPAddress;
  userAgent?: string;
  url: string;
  endpoint: string;
  method: string;
  requestPayloadHash?: string;
  requestPayloadSize?: number;
  requestContentType?: string;
  headersFingerprint?: string;
  headersSafeMetadata?: string;
  headersSensitiveCount?: number;
  sessionMetadataHash?: string;
  sessionSafeFlags?: string;
  failureReason?: string;
  blockReason?: string;
  mitigationAction?: string;
  mfaVerified?: boolean;
  browserName?: string;
  browserVersion?: string;
  browserMajor?: string;
  osName?: string;
  osVersion?: string;
  engineName?: string;
  engineVersion?: string;
  deviceVendor?: string;
  deviceModel?: string;
  deviceCategory?: DeviceCategory;
  cpu?: string;
  isBot?: boolean;
  isMobile?: boolean;
  isTablet?: boolean;
  isDesktop?: boolean;
  isSmartTV?: boolean;
  isConsole?: boolean;
  isWearable?: boolean;
  isXR?: boolean;
  isEmbedded?: boolean;
  connectionType?: ConnectionType;
  isAnonymized?: boolean;
  networkProvider?: string;
  networkConfidence?: number;
  threatLevel?: ThreatLevel;
  riskScore: ThreatScore;
  suspicious?: boolean;
  fingerprintHash?: SecurityFingerprint;
  blocked?: boolean;
  confidenceScore?: number;
  attackSignature?: string;
  maliciousPattern?: string;
  userId?: string;
  sessionId?: string;
  geolocation?: string;
  responseTime?: number;
  createdAt?: Date;
}

// Interfaz para snapshot de evento de seguridad
export interface SecurityEventSnapshot {
  id: string;
  eventType: EventType;
  eventCategory: EventCategory;
  outcome: EventOutcome;
  ipAddress: string;
  userAgent: string;
  url: string;
  endpoint: string;
  method: string;
  requestPayloadHash?: string;
  requestPayloadSize?: number;
  requestContentType?: string;
  headersFingerprint?: string;
  headersSafeMetadata?: string;
  headersSensitiveCount: number;
  sessionMetadataHash?: string;
  sessionSafeFlags?: string;
  failureReason?: string;
  blockReason?: string;
  mitigationAction?: string;
  mfaVerified?: boolean;
  browserName?: string;
  browserVersion?: string;
  browserMajor?: string;
  osName?: string;
  osVersion?: string;
  engineName?: string;
  engineVersion?: string;
  deviceVendor?: string;
  deviceModel?: string;
  deviceCategory?: DeviceCategory;
  cpu?: string;
  isBot: boolean;
  isMobile: boolean;
  isTablet: boolean;
  isDesktop: boolean;
  isSmartTV: boolean;
  isConsole: boolean;
  isWearable: boolean;
  isXR: boolean;
  isEmbedded: boolean;
  connectionType: ConnectionType;
  isAnonymized: boolean;
  networkProvider?: string;
  networkConfidence: number;
  threatLevel: ThreatLevel;
  riskScore: number;
  suspicious: boolean;
  fingerprintHash?: string;
  blocked: boolean;
  confidenceScore: number;
  attackSignature?: string;
  maliciousPattern?: string;
  userId?: string;
  sessionId?: string;
  geolocation?: string;
  responseTime?: number;
  createdAt: Date;
}

/**
 * SecurityEvent - Entidad principal de evento de seguridad
 */
export class SecurityEventEntity {
  readonly id: IdValue;
  
  // ============== DATOS BÁSICOS DEL REQUEST ==============
  readonly eventType: EventType;
  readonly eventCategory: EventCategory;
  readonly outcome: EventOutcome;
  readonly ipAddress: IPAddress;
  readonly userAgent: string;
  readonly url: string;
  readonly endpoint: string;
  readonly method: string;
  
  // ============== DATOS DEL PAYLOAD Y HEADERS ==============
  readonly requestPayloadHash?: string;
  readonly requestPayloadSize?: number;
  readonly requestContentType?: string;
  readonly headersFingerprint?: string;
  readonly headersSafeMetadata?: string; // JSON
  readonly headersSensitiveCount: number;
  
  // ============== METADATOS DE SESIÓN ==============
  readonly sessionMetadataHash?: string;
  readonly sessionSafeFlags?: string; // JSON
  
  // ============== CAMPOS ÚNICOS DE SESSIONS ==============
  readonly failureReason?: string;
  readonly blockReason?: string;
  readonly mitigationAction?: string;
  readonly mfaVerified?: boolean;
  
  // ============== INFORMACIÓN DEL BROWSER ==============
  readonly browserName?: string;
  readonly browserVersion?: string;
  readonly browserMajor?: string;
  readonly osName?: string;
  readonly osVersion?: string;
  readonly engineName?: string;
  readonly engineVersion?: string;
  readonly deviceVendor?: string;
  readonly deviceModel?: string;
  readonly deviceCategory?: DeviceCategory;
  readonly cpu?: string;
  
  // ============== FLAGS BOOLEANOS DE DISPOSITIVO ==============
  readonly isBot: boolean;
  readonly isMobile: boolean;
  readonly isTablet: boolean;
  readonly isDesktop: boolean;
  readonly isSmartTV: boolean;
  readonly isConsole: boolean;
  readonly isWearable: boolean;
  readonly isXR: boolean;
  readonly isEmbedded: boolean;
  
  // ============== INFORMACIÓN DE RED Y CONEXIÓN ==============
  readonly connectionType: ConnectionType;
  readonly isAnonymized: boolean;
  readonly networkProvider?: string;
  readonly networkConfidence: number; // 0-100
  
  // ============== INFORMACIÓN DE SEGURIDAD ==============
  readonly threatLevel: ThreatLevel;
  readonly riskScore: ThreatScore;
  readonly suspicious: boolean;
  readonly fingerprintHash?: SecurityFingerprint;
  readonly blocked: boolean;
  readonly confidenceScore: number; // 0-100
  readonly attackSignature?: string;
  readonly maliciousPattern?: string;
  
  // ============== RELACIONES ==============
  readonly userId?: string;
  readonly sessionId?: string;
  readonly geolocation?: string; // JSON
  readonly responseTime?: number; // ms
  
  // ============== TIMESTAMPS ==============
  readonly createdAt: Date;

  private constructor(props: SecurityEventProps) {
    // Validaciones de dominio
    if (!props.ipAddress) {
      throw new Error('IP Address is required');
    }
    
    if (!props.endpoint) {
      throw new Error('Endpoint is required');
    }
    
    if (!props.url) {
      throw new Error('URL is required');
    }
    
    // Los Value Objects ya tienen sus propias validaciones
    if (props.networkConfidence !== undefined && (props.networkConfidence < 0 || props.networkConfidence > 100)) {
      throw new Error('Network confidence must be between 0 and 100');
    }

    if (props.confidenceScore !== undefined && (props.confidenceScore < 0 || props.confidenceScore > 100)) {
      throw new Error('Confidence score must be between 0 and 100');
    }

    // Generar ID si no se proporciona
    this.id = props.id ? new IdValue(props.id) : new IdValue();
    this.eventType = props.eventType;
    this.eventCategory = props.eventCategory || 'AUTH';
    this.outcome = props.outcome;
    this.ipAddress = props.ipAddress;
    this.userAgent = props.userAgent || 'unknown';
    this.url = props.url;
    this.endpoint = props.endpoint;
    this.method = props.method;
    this.requestPayloadHash = props.requestPayloadHash;
    this.requestPayloadSize = props.requestPayloadSize;
    this.requestContentType = props.requestContentType;
    this.headersFingerprint = props.headersFingerprint;
    this.headersSafeMetadata = props.headersSafeMetadata;
    this.headersSensitiveCount = props.headersSensitiveCount || 0;
    this.sessionMetadataHash = props.sessionMetadataHash;
    this.sessionSafeFlags = props.sessionSafeFlags;
    this.failureReason = props.failureReason;
    this.blockReason = props.blockReason;
    this.mitigationAction = props.mitigationAction;
    this.mfaVerified = props.mfaVerified;
    this.browserName = props.browserName;
    this.browserVersion = props.browserVersion;
    this.browserMajor = props.browserMajor;
    this.osName = props.osName;
    this.osVersion = props.osVersion;
    this.engineName = props.engineName;
    this.engineVersion = props.engineVersion;
    this.deviceVendor = props.deviceVendor;
    this.deviceModel = props.deviceModel;
    this.deviceCategory = props.deviceCategory;
    this.cpu = props.cpu;
    this.isBot = props.isBot || false;
    this.isMobile = props.isMobile || false;
    this.isTablet = props.isTablet || false;
    this.isDesktop = props.isDesktop || false;
    this.isSmartTV = props.isSmartTV || false;
    this.isConsole = props.isConsole || false;
    this.isWearable = props.isWearable || false;
    this.isXR = props.isXR || false;
    this.isEmbedded = props.isEmbedded || false;
    this.connectionType = props.connectionType || 'direct';
    this.isAnonymized = props.isAnonymized || false;
    this.networkProvider = props.networkProvider;
    this.networkConfidence = props.networkConfidence || 0;
    this.threatLevel = props.threatLevel || 'low';
    this.riskScore = props.riskScore;
    this.suspicious = props.suspicious || false;
    this.fingerprintHash = props.fingerprintHash;
    this.blocked = props.blocked || false;
    this.confidenceScore = props.confidenceScore || 50;
    this.attackSignature = props.attackSignature;
    this.maliciousPattern = props.maliciousPattern;
    this.userId = props.userId;
    this.sessionId = props.sessionId;
    this.geolocation = props.geolocation;
    this.responseTime = props.responseTime;
    this.createdAt = props.createdAt || new Date();
  }

  /**
   * Verifica si el evento representa una amenaza crítica
   */
  isCriticalThreat(): boolean {
    return this.threatLevel === 'critical' || this.riskScore.isCritical();
  }

  /**
   * Verifica si el evento debe ser bloqueado
   */
  shouldBeBlocked(): boolean {
    return this.blocked || this.isCriticalThreat();
  }

  /**
   * Verifica si es un dispositivo móvil
   */
  isMobileDevice(): boolean {
    return this.isMobile || this.isTablet;
  }

  /**
   * Verifica si es un bot o dispositivo automatizado
   */
  isAutomatedRequest(): boolean {
    return this.isBot || this.deviceCategory === 'bot';
  }

  /**
   * Verifica si la conexión es sospechosa
   */
  hasSuspiciousConnection(): boolean {
    return this.connectionType === 'tor' || 
           this.connectionType === 'vpn' || 
           this.isAnonymized;
  }

  /**
   * Obtiene una descripción legible del evento
   */
  getDescription(): string {
    return `${this.eventType} from ${this.ipAddress.getValue()} on ${this.endpoint} - ${this.outcome}`;
  }

  /**
   * Snapshot para persistencia
   */
  toSnapshot(): SecurityEventSnapshot {
    return {
      id: this.id.value,
      eventType: this.eventType,
      eventCategory: this.eventCategory,
      outcome: this.outcome,
      ipAddress: this.ipAddress.getValue(),
      userAgent: this.userAgent,
      url: this.url,
      endpoint: this.endpoint,
      method: this.method,
      requestPayloadHash: this.requestPayloadHash,
      requestPayloadSize: this.requestPayloadSize,
      requestContentType: this.requestContentType,
      headersFingerprint: this.headersFingerprint,
      headersSafeMetadata: this.headersSafeMetadata,
      headersSensitiveCount: this.headersSensitiveCount,
      sessionMetadataHash: this.sessionMetadataHash,
      sessionSafeFlags: this.sessionSafeFlags,
      failureReason: this.failureReason,
      blockReason: this.blockReason,
      mitigationAction: this.mitigationAction,
      mfaVerified: this.mfaVerified,
      browserName: this.browserName,
      browserVersion: this.browserVersion,
      browserMajor: this.browserMajor,
      osName: this.osName,
      osVersion: this.osVersion,
      engineName: this.engineName,
      engineVersion: this.engineVersion,
      deviceVendor: this.deviceVendor,
      deviceModel: this.deviceModel,
      deviceCategory: this.deviceCategory,
      cpu: this.cpu,
      isBot: this.isBot,
      isMobile: this.isMobile,
      isTablet: this.isTablet,
      isDesktop: this.isDesktop,
      isSmartTV: this.isSmartTV,
      isConsole: this.isConsole,
      isWearable: this.isWearable,
      isXR: this.isXR,
      isEmbedded: this.isEmbedded,
      connectionType: this.connectionType,
      isAnonymized: this.isAnonymized,
      networkProvider: this.networkProvider,
      networkConfidence: this.networkConfidence,
      threatLevel: this.threatLevel,
      riskScore: this.riskScore.getValue(),
      suspicious: this.suspicious,
      fingerprintHash: this.fingerprintHash?.getValue(),
      blocked: this.blocked,
      confidenceScore: this.confidenceScore,
      attackSignature: this.attackSignature,
      maliciousPattern: this.maliciousPattern,
      userId: this.userId,
      sessionId: this.sessionId,
      geolocation: this.geolocation,
      responseTime: this.responseTime,
      createdAt: this.createdAt,
    };
  }

  /**
   * Crea una instancia desde un snapshot
   */
  static fromSnapshot(snapshot: SecurityEventSnapshot): SecurityEventEntity {
    return new SecurityEventEntity({
      id: snapshot.id,
      eventType: snapshot.eventType,
      eventCategory: snapshot.eventCategory,
      outcome: snapshot.outcome,
      ipAddress: new IPAddress(snapshot.ipAddress),
      userAgent: snapshot.userAgent,
      url: snapshot.url,
      endpoint: snapshot.endpoint,
      method: snapshot.method,
      requestPayloadHash: snapshot.requestPayloadHash,
      requestPayloadSize: snapshot.requestPayloadSize,
      requestContentType: snapshot.requestContentType,
      headersFingerprint: snapshot.headersFingerprint,
      headersSafeMetadata: snapshot.headersSafeMetadata,
      headersSensitiveCount: snapshot.headersSensitiveCount,
      sessionMetadataHash: snapshot.sessionMetadataHash,
      sessionSafeFlags: snapshot.sessionSafeFlags,
      failureReason: snapshot.failureReason,
      blockReason: snapshot.blockReason,
      mitigationAction: snapshot.mitigationAction,
      mfaVerified: snapshot.mfaVerified,
      browserName: snapshot.browserName,
      browserVersion: snapshot.browserVersion,
      browserMajor: snapshot.browserMajor,
      osName: snapshot.osName,
      osVersion: snapshot.osVersion,
      engineName: snapshot.engineName,
      engineVersion: snapshot.engineVersion,
      deviceVendor: snapshot.deviceVendor,
      deviceModel: snapshot.deviceModel,
      deviceCategory: snapshot.deviceCategory,
      cpu: snapshot.cpu,
      isBot: snapshot.isBot,
      isMobile: snapshot.isMobile,
      isTablet: snapshot.isTablet,
      isDesktop: snapshot.isDesktop,
      isSmartTV: snapshot.isSmartTV,
      isConsole: snapshot.isConsole,
      isWearable: snapshot.isWearable,
      isXR: snapshot.isXR,
      isEmbedded: snapshot.isEmbedded,
      connectionType: snapshot.connectionType,
      isAnonymized: snapshot.isAnonymized,
      networkProvider: snapshot.networkProvider,
      networkConfidence: snapshot.networkConfidence,
      threatLevel: snapshot.threatLevel,
      riskScore: new ThreatScore(snapshot.riskScore),
      suspicious: snapshot.suspicious,
      fingerprintHash: snapshot.fingerprintHash ? new SecurityFingerprint(snapshot.fingerprintHash) : undefined,
      blocked: snapshot.blocked,
      confidenceScore: snapshot.confidenceScore,
      attackSignature: snapshot.attackSignature,
      maliciousPattern: snapshot.maliciousPattern,
      userId: snapshot.userId,
      sessionId: snapshot.sessionId,
      geolocation: snapshot.geolocation,
      responseTime: snapshot.responseTime,
      createdAt: snapshot.createdAt,
    });
  }

  // Método estático privado para creación (siguiendo el patrón de UserEntity)
  static _create(props: SecurityEventProps): SecurityEventEntity {
    return new SecurityEventEntity(props);
  }
}

/**
 * Clase dedicada para métodos de fábrica de dominio
 */
export class DomainSecurityEventFactory {
  static create(props: SecurityEventProps): SecurityEventEntity {
    return SecurityEventEntity._create(props);
  }

  static createLoginAttempt(
    ipAddress: IPAddress,
    outcome: EventOutcome,
    additionalProps: Partial<SecurityEventProps> = {}
  ): SecurityEventEntity {
    return SecurityEventEntity._create({
      eventType: outcome === 'SUCCESS' ? 'LOGIN_SUCCESS' : 'LOGIN_FAILURE',
      eventCategory: 'AUTH',
      outcome,
      ipAddress,
      endpoint: '/auth/login',
      url: '/auth/login',
      method: 'POST',
      riskScore: new ThreatScore(0),
      ...additionalProps,
    });
  }

  static createSuspiciousActivity(
    ipAddress: IPAddress,
    endpoint: string,
    riskScore: ThreatScore,
    additionalProps: Partial<SecurityEventProps> = {}
  ): SecurityEventEntity {
    return SecurityEventEntity._create({
      eventType: 'SUSPICIOUS_ACTIVITY',
      eventCategory: 'SECURITY',
      outcome: 'BLOCKED',
      ipAddress,
      endpoint,
      url: endpoint,
      method: 'GET',
      riskScore,
      suspicious: true,
      blocked: true,
      threatLevel: 'high',
      ...additionalProps,
    });
  }

  /**
   * Crea un evento de seguridad básico (sin dependencias externas)
   */
  static createBasicEvent(params: {
    eventType: EventType;
    ipAddress: IPAddress;
    endpoint: string;
    url: string;
    method: string;
    threatLevel: ThreatLevel;
    riskScore: ThreatScore;
    blocked: boolean;
    reason?: string;
    additionalProps?: Partial<SecurityEventProps>;
  }): SecurityEventEntity {
    return SecurityEventEntity._create({
      eventType: params.eventType,
      eventCategory: 'SECURITY',
      outcome: params.blocked ? EVENT_OUTCOMES.BLOCKED : EVENT_OUTCOMES.MITIGATED,
      ipAddress: params.ipAddress,
      url: params.url,
      endpoint: params.endpoint,
      method: params.method,
      threatLevel: params.threatLevel,
      riskScore: params.riskScore,
      blocked: params.blocked,
      confidenceScore: params.blocked ? 90 : 50,
      maliciousPattern: params.reason,
      createdAt: new Date(),
      ...params.additionalProps,
    });
  }
}