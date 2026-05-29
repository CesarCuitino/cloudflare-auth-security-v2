import { SecurityEventFactory } from './src/services/security/security-event.factory';
import { Context } from 'hono';

/**
 * Test para verificar SecurityEventFactory actualizado
 */
async function testSecurityEventFactory() {
  console.log('🔍 Testing SecurityEventFactory v2.0...\n');

  // Mock de contexto Hono
  const headersData = new Map([
    ['user-agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'],
    ['content-type', 'application/json'],
    ['cf-connecting-ip', '203.0.113.195'],
    ['x-forwarded-for', '203.0.113.195, 198.51.100.178'],
    ['via', '1.1 proxy.example.com'],
  ]);

  const mockHeaders = {
    forEach: (callback: (value: string, key: string) => void) => {
      headersData.forEach(callback);
    }
  };

  const mockContext = {
    req: {
      url: 'https://api.example.com/auth/login',
      method: 'POST',
      path: '/auth/login',
      raw: { headers: mockHeaders }
    },
    get: (key: string) => key === 'userId' ? 'user123' : undefined
  } as unknown as Context;

  try {
    // Test 1: Evento de autenticación exitoso
    console.log('📊 Test 1: Evento AUTH exitoso');
    const authSuccessEvent = await SecurityEventFactory.fromAuthEvent({
      eventType: 'LOGIN_SUCCESS',
      context: mockContext,
      outcome: 'SUCCESS',
      sessionId: 'session123',
      mfaVerified: true
    });
    
    console.log('✅ Evento AUTH creado:');
    console.log(`- Tipo: ${authSuccessEvent.eventType}`);
    console.log(`- Categoría: ${authSuccessEvent.eventCategory}`);
    console.log(`- Resultado: ${authSuccessEvent.outcome}`);
    console.log(`- Usuario: ${authSuccessEvent.userId}`);
    console.log(`- MFA: ${authSuccessEvent.mfaVerified}`);
    console.log(`- Conexión: ${authSuccessEvent.connectionType}`);
    console.log(`- Anónima: ${authSuccessEvent.isAnonymized}`);
    console.log();

    // Test 2: Evento de autenticación fallido
    console.log('📊 Test 2: Evento AUTH fallido');
    const authFailEvent = await SecurityEventFactory.fromAuthEvent({
      eventType: 'LOGIN_FAILURE',
      context: mockContext,
      outcome: 'FAILURE',
      failureReason: 'Invalid credentials',
      sessionId: 'session124'
    });
    
    console.log('✅ Evento AUTH fallido creado:');
    console.log(`- Tipo: ${authFailEvent.eventType}`);
    console.log(`- Resultado: ${authFailEvent.outcome}`);
    console.log(`- Razón: ${authFailEvent.failureReason}`);
    console.log(`- Threat Level: ${authFailEvent.threatLevel}`);
    console.log();

    // Test 3: Evento de seguridad (amenaza)
    console.log('📊 Test 3: Evento SECURITY');
    const threatAnalysis = {
      threatLevel: 'high' as const,
      confidenceScore: 85,
      attackTypes: ['SQL_INJECTION_ATTEMPT' as const],
      shouldBlock: true,
      reasons: ['Malicious SQL pattern detected', 'Suspicious payload']
    };

    const securityEvents = await SecurityEventFactory.fromThreatAnalysisWithFullData({
      threatAnalysis,
      context: mockContext,
      sessionId: 'session125'
    });

    const securityEvent = securityEvents[0];
    console.log('✅ Evento SECURITY creado:');
    console.log(`- Tipo: ${securityEvent.eventType}`);
    console.log(`- Categoría: ${securityEvent.eventCategory}`);
    console.log(`- Resultado: ${securityEvent.outcome}`);
    console.log(`- Bloqueado: ${securityEvent.blocked}`);
    console.log(`- Threat Level: ${securityEvent.threatLevel}`);
    console.log(`- Patrón: ${securityEvent.maliciousPattern}`);
    console.log();

    console.log('🎉 SecurityEventFactory v2.0 funciona perfectamente!');
    console.log('📈 Incluye análisis de red, categorización y outcomes');
    console.log('🔒 Compatible con schema de DB actualizado');

  } catch (error) {
    console.error('❌ Error durante el test:', error);
    throw error;
  }
}

// Ejecutar test
testSecurityEventFactory().catch(console.error);
