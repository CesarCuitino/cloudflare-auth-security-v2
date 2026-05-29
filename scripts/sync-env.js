import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import toml from '@iarna/toml';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '..');

const environment = process.argv[2];
if (!environment) {
  console.error('❌ Error: No environment specified. Usage: node sync-env.js <environment>');
  process.exit(1);
}

const envFilePath = path.join(projectRoot, `.env.${environment}`);
const wranglerTomlPath = path.join(projectRoot, 'wrangler.toml');

if (!fs.existsSync(envFilePath)) {
  console.error(`❌ Error: Environment file not found at ${envFilePath}`);
  process.exit(1);
}

console.log(`🔄 Syncing environment variables from ${envFilePath} to wrangler.toml...`);

// 1. Cargar las variables de entorno desde el archivo .env
const envConfig = dotenv.parse(fs.readFileSync(envFilePath));

// 2. Cargar el contenido actual de wrangler.toml
const wranglerTomlContent = fs.readFileSync(wranglerTomlPath, 'utf-8');
const wranglerConfig = toml.parse(wranglerTomlContent);

// 3. Identificar las variables que NO son secretas
const nonSecretVars = Object.entries(envConfig).reduce((acc, [key, value]) => {
  // Asumimos que cualquier variable que termine en _SECRET es un secreto y no debe ir en wrangler.toml
  if (!key.endsWith('_SECRET')) {
    acc[key] = value;
  } else {
    console.log(`🤫  Skipping secret: ${key}`);
  }
  return acc;
}, {});

// 4. Actualizar la sección de [vars] o [env.production.vars]
if (environment === 'development') {
  wranglerConfig.vars = {
    ...wranglerConfig.vars,
    ...nonSecretVars,
  };
} else if (environment === 'production' && wranglerConfig.env && wranglerConfig.env.production) {
  wranglerConfig.env.production.vars = {
    ...wranglerConfig.env.production.vars,
    ...nonSecretVars,
  };
} else {
  console.warn(
    `⚠️  Warning: No configuration section found for environment "${environment}" in wrangler.toml`,
  );
}

// 5. Escribir los cambios de vuelta a wrangler.toml
fs.writeFileSync(wranglerTomlPath, toml.stringify(wranglerConfig));

console.log('✅  wrangler.toml has been successfully updated.');
