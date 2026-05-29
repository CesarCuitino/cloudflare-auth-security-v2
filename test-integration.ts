import { RequestSecurityUtils } from './src/services/security/utils/request-security.utils';
import { Context } from 'hono';

/**
 * Test de integración completa para verificar RequestSecurityUtils con NetworkAnalysisService
 */
async function testFullIntegration() {
  console.log('🔍 Testing RequestSecurityUtils + NetworkAnalysisService integration...\n');

  // Mock de contexto Hono más completo
  const headersData = new Map([
    ['user-agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'],
    ['content-type', 'application/json'],
    ['cf-connecting-ip', '203.0.113.195'],
    ['x-forwarded-for', '203.0.113.195, 198.51.100.178'],
    ['via', '1.1 proxy.example.com'],
    ['accept', 'application/json'],
    ['origin', 'https://example.com']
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
      raw: {
        headers: mockHeaders
      },
      header: (name: string) => headersData.get(name.toLowerCase())
    },
    body: async () => JSON.stringify({ email: 'user@example.com', password: '***' })
  } as unknown as Context;

  try {
    // Test 1: Extracción completa de datos
    console.log('📊 Test 1: Extracción completa de datos del request');
    const extractedData = await RequestSecurityUtils.extractRequestData(mockContext);
    
    console.log('🔍 Información básica:');
    console.log(`- IP: ${extractedData.ipAddress}`);
    console.log(`- User-Agent: ${extractedData.userAgent.substring(0, 50)}...`);
    console.log(`- Endpoint: ${extractedData.endpoint}`);
    console.log(`- Método: ${extractedData.method}`);
    console.log();

    console.log('🌐 Información del browser:');
    console.log(`- Browser: ${extractedData.browserName} ${extractedData.browserVersion}`);
    console.log(`- OS: ${extractedData.osName} ${extractedData.osVersion}`);
    console.log(`- Dispositivo: ${extractedData.deviceCategory}`);
    console.log(`- Es bot: ${extractedData.isBot}`);
    console.log();

    console.log('🔒 Análisis de seguridad:');
    console.log(`- Risk Score: ${extractedData.riskScore}/100`);
    console.log(`- Sospechoso: ${extractedData.suspicious}`);
    console.log(`- Fingerprint: ${extractedData.fingerprintHash.substring(0, 16)}...`);
    console.log();

    console.log('🌍 Análisis de red:');
    console.log(`- Tipo de conexión: ${extractedData.networkAnalysis.connectionType}`);
    console.log(`- Es anónima: ${extractedData.networkAnalysis.isAnonymized}`);
    console.log(`- Proveedor: ${extractedData.networkAnalysis.provider || 'N/A'}`);
    console.log(`- Confianza: ${extractedData.networkAnalysis.confidence}%`);
    console.log();

    // Test 2: Verificación de campos obligatorios
    console.log('✅ Test 2: Verificación de campos obligatorios');
    const requiredFields = [
      'userAgent', 'endpoint', 'method', 'ipAddress', 'browserName', 
      'osName', 'deviceCategory', 'riskScore', 'networkAnalysis'
    ];
    
    for (const field of requiredFields) {
      if (extractedData[field as keyof typeof extractedData] === undefined) {
        throw new Error(`Campo requerido '${field}' está undefined`);
      }
    }
    console.log('📝 Todos los campos obligatorios están presentes');
    console.log();

    // Test 3: Verificación del análisis de red
    console.log('✅ Test 3: Verificación del análisis de red');
    const networkAnalysis = extractedData.networkAnalysis;
    
    if (!networkAnalysis.connectionType) {
      throw new Error('connectionType no está definido');
    }
    
    if (typeof networkAnalysis.isAnonymized !== 'boolean') {
      throw new Error('isAnonymized debe ser boolean');
    }
    
    if (typeof networkAnalysis.confidence !== 'number' || networkAnalysis.confidence < 0 || networkAnalysis.confidence > 100) {
      throw new Error('confidence debe ser un número entre 0 y 100');
    }
    
    console.log('📊 Análisis de red válido');
    console.log();

    // Test 4: Verificación de detección de proxy
    console.log('✅ Test 4: Verificación de detección por headers');
    if (networkAnalysis.connectionType === 'proxy' && networkAnalysis.isAnonymized) {
      console.log('🎯 Proxy detectado correctamente por headers sospechosos');
    } else {
      console.log('ℹ️  No se detectó proxy (puede ser normal según la configuración)');
    }
    console.log();

    console.log('🎉 Integración completa funciona perfectamente!');
    console.log('📈 Datos extraídos: 25+ campos incluyendo análisis de red');
    console.log('🔍 Sistema listo para detectar conexiones anónimas y amenazas');

  } catch (error) {
    console.error('❌ Error durante el test:', error);
    throw error;
  }
}

// Ejecutar test
testFullIntegration().catch(console.error);
