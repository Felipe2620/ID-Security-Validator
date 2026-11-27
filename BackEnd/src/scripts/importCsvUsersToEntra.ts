import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const CSV_PATH = path.resolve(
  __dirname,
  '../../../DataBase/entra_bulk_300_users.csv'
);

interface CsvUserRow {
  displayName: string;
  userPrincipalName: string;
  initialPassword: string;
  blockSignIn: boolean;
  givenName: string;
  surname: string;
  jobTitle: string;
  department: string;
  usageLocation: string;
  streetAddress: string;
  state: string;
  country: string;
  officeLocation: string;
  city: string;
  postalCode: string;
  businessPhone: string;
  mobilePhone: string;
}

function getAzureCliGraphToken(): string {
  const raw = execSync(
    'az account get-access-token --resource-type ms-graph --query accessToken -o tsv',
    { encoding: 'utf8' }
  ).trim();
  if (!raw || raw.length < 50) {
    throw new Error(
      'No se pudo obtener un token de Microsoft Graph desde Azure CLI. Ejecute "az login".'
    );
  }
  return raw;
}

function parseCsvLine(line: string): string[] {
  const fields: string[] = [];
  let current = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        current += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        current += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      fields.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  fields.push(current);
  return fields;
}

function loadUsersFromCsv(csvPath: string): CsvUserRow[] {
  const raw = fs.readFileSync(csvPath, 'utf8');
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  // Saltar línea 1 (version:v1.0) y línea 2 (cabeceras)
  const dataLines = lines.slice(2);
  return dataLines.map((line) => {
    const cols = parseCsvLine(line);
    return {
      displayName: cols[0] || '',
      userPrincipalName: cols[1] || '',
      initialPassword: cols[2] || 'UscLab2026*001',
      blockSignIn: (cols[3] || '').toLowerCase() === 'yes',
      givenName: cols[4] || '',
      surname: cols[5] || '',
      jobTitle: cols[6] || '',
      department: cols[7] || '',
      usageLocation: cols[8] || 'CO',
      streetAddress: cols[9] || '',
      state: cols[10] || '',
      country: cols[11] || 'Colombia',
      officeLocation: cols[12] || '',
      city: cols[13] || '',
      postalCode: cols[14] || '',
      businessPhone: cols[15] || '',
      mobilePhone: cols[16] || '',
    };
  });
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchExistingLabUsers(
  token: string
): Promise<Map<string, string>> {
  const existing = new Map<string, string>();
  let nextUrl: string | null =
    'https://graph.microsoft.com/v1.0/users?$select=id,userPrincipalName&$top=999';

  while (nextUrl) {
    const res = await fetch(nextUrl, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) {
      throw new Error(`Error listando usuarios existentes: HTTP ${res.status}`);
    }
    const data = (await res.json()) as {
      value?: Array<{ id: string; userPrincipalName?: string }>;
      '@odata.nextLink'?: string;
    };
    for (const u of data.value || []) {
      if (u.userPrincipalName) {
        existing.set(u.userPrincipalName.toLowerCase(), u.id);
      }
    }
    nextUrl = data['@odata.nextLink'] || null;
  }
  return existing;
}

async function sendBatch(
  token: string,
  requests: Array<{
    id: string;
    method: 'POST' | 'DELETE';
    url: string;
    headers?: Record<string, string>;
    body?: Record<string, unknown>;
  }>,
  attempt = 1
): Promise<Array<{ id: string; status: number; body?: unknown }>> {
  const res = await fetch('https://graph.microsoft.com/v1.0/$batch', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ requests }),
  });

  if ((res.status === 429 || res.status === 503) && attempt <= 4) {
    const retryAfter = Number(res.headers.get('Retry-After') || 5);
    await sleep(Math.min(20, retryAfter) * 1000);
    return sendBatch(token, requests, attempt + 1);
  }

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Fallo en Graph /$batch (HTTP ${res.status}): ${errText}`);
  }

  const data = (await res.json()) as {
    responses?: Array<{
      id: string;
      status: number;
      headers?: Record<string, string>;
      body?: unknown;
    }>;
  };

  const responses = data.responses || [];
  const throttledIds = responses
    .filter((r) => r.status === 429 || r.status === 503)
    .map((r) => r.id);

  if (throttledIds.length > 0 && attempt <= 4) {
    await sleep(3000);
    const retryReqs = requests.filter((r) => throttledIds.includes(r.id));
    const retried = await sendBatch(token, retryReqs, attempt + 1);
    const okOnes = responses.filter((r) => !throttledIds.includes(r.id));
    return [...okOnes, ...retried];
  }

  return responses;
}

async function runCleanup(token: string) {
  const existing = await fetchExistingLabUsers(token);
  const labEntries = Array.from(existing.entries()).filter(([upn]) =>
    /\.lab\d{3}@/i.test(upn)
  );

  if (labEntries.length === 0) {
    console.log('✅ No se encontraron usuarios .labNNN en el Tenant para limpiar.');
    return;
  }

  console.log(`🧹 Eliminando ${labEntries.length} usuarios de laboratorio (.labNNN)...`);
  let deleted = 0;

  for (let i = 0; i < labEntries.length; i += 20) {
    const chunk = labEntries.slice(i, i + 20);
    const reqs = chunk.map(([upn, id], idx) => ({
      id: `del_${i + idx}`,
      method: 'DELETE' as const,
      url: `/users/${encodeURIComponent(id)}`,
    }));
    const responses = await sendBatch(token, reqs);
    deleted += responses.filter((r) => r.status === 204 || r.status === 200).length;
    console.log(`   Progreso limpieza: ${deleted}/${labEntries.length}`);
  }
  console.log(`✅ Limpieza completada: ${deleted} usuarios eliminados.`);
}

async function main() {
  const isCleanup = process.argv.includes('--cleanup');
  console.log('🔐 Obteniendo token de Microsoft Graph desde Azure CLI (az)...');
  const token = getAzureCliGraphToken();

  if (isCleanup) {
    await runCleanup(token);
    return;
  }

  const users = loadUsersFromCsv(CSV_PATH);
  console.log(`📄 Leídos ${users.length} usuarios desde ${CSV_PATH}`);

  const existing = await fetchExistingLabUsers(token);
  const toCreate = users.filter(
    (u) => !existing.has(u.userPrincipalName.toLowerCase())
  );

  if (toCreate.length === 0) {
    console.log(
      `✅ Los ${users.length} usuarios del CSV ya existen en el Tenant de Entra ID.`
    );
    return;
  }

  console.log(
    `🚀 Creando ${toCreate.length} usuarios en Microsoft Entra ID usando lotes Graph /$batch (20 por lote)...`
  );

  let createdCount = 0;
  let failedCount = 0;
  const sampleErrors: string[] = [];

  for (let i = 0; i < toCreate.length; i += 20) {
    const chunk = toCreate.slice(i, i + 20);
    const requests = chunk.map((u, idx) => {
      const mailNickname = u.userPrincipalName
        .split('@')[0]
        .replace(/[^a-zA-Z0-9._-]/g, '');

      return {
        id: `usr_${i + idx}`,
        method: 'POST' as const,
        url: '/users',
        headers: { 'Content-Type': 'application/json' },
        body: {
          accountEnabled: !u.blockSignIn,
          displayName: u.displayName,
          mailNickname,
          userPrincipalName: u.userPrincipalName,
          givenName: u.givenName,
          surname: u.surname,
          jobTitle: u.jobTitle,
          department: u.department,
          usageLocation: u.usageLocation,
          streetAddress: u.streetAddress,
          state: u.state,
          country: u.country,
          officeLocation: u.officeLocation,
          city: u.city,
          postalCode: u.postalCode,
          businessPhones: u.businessPhone ? [u.businessPhone] : [],
          mobilePhone: u.mobilePhone || null,
          passwordProfile: {
            forceChangePasswordNextSignIn: false,
            password: u.initialPassword,
          },
        },
      };
    });

    const responses = await sendBatch(token, requests);
    for (const r of responses) {
      if (r.status === 201 || r.status === 200) {
        createdCount++;
      } else {
        failedCount++;
        if (sampleErrors.length < 3) {
          sampleErrors.push(`HTTP ${r.status}: ${JSON.stringify(r.body)}`);
        }
      }
    }

    console.log(
      `   Progreso: ${Math.min(i + chunk.length, toCreate.length)}/${toCreate.length} (Creados: ${createdCount}, Fallidos: ${failedCount})`
    );
  }

  console.log('\n============================================================');
  console.log(`✅ APROVISIONAMIENTO FINALIZADO EN MICROSOFT ENTRA ID`);
  console.log(`   • Usuarios creados exitosamente : ${createdCount}`);
  console.log(`   • Ya existentes (omitidos)      : ${users.length - toCreate.length}`);
  console.log(`   • Errores                       : ${failedCount}`);
  if (sampleErrors.length > 0) {
    console.log('   • Muestra de errores:', sampleErrors);
  }
  console.log('============================================================\n');
}

main().catch((err) => {
  console.error('❌ Error ejecutando importación CSV:', err instanceof Error ? err.message : err);
  process.exit(1);
});
