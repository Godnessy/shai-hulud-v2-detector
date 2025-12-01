/**
 * Secure Sha1-Hulud Package Scanner
 * Scans npm projects for compromised packages using local CSV data
 */

const fs = require('fs');
const path = require('path');

function findCSVFile() {
  const files = fs.readdirSync(__dirname).filter(f => f.endsWith('.csv'));
  if (files.length === 0) {
    console.error('Error: No CSV file found in scanner directory');
    process.exit(2);
  }
  if (files.length > 1) {
    console.error('Error: Multiple CSV files found. Please keep only one, the most updated one.');
    files.forEach(f => console.error(`  • ${f}`));
    process.exit(2);
  }
  return path.join(__dirname, files[0]);
}

const CSV_PATH = findCSVFile();

const LOCK_FILES = ['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml'];

const results = {
  rootPath: '',
  csvEntries: 0,
  projects: [],
  totalPackages: 0,
  totalMatches: [],
  warnings: [],
  issues: [],
  status: 'CLEAN'
};

function findProjectDirs(dir, found = []) {
  if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) return found;
  
  const entries = fs.readdirSync(dir);
  
  const hasPackageJson = entries.includes('package.json');
  const hasLockFile = LOCK_FILES.some(lf => entries.includes(lf));
  
  if (hasPackageJson && hasLockFile) {
    found.push(dir);
  }
  
  for (const entry of entries) {
    if (entry === 'node_modules' || entry === '.git') continue;
    const fullPath = path.join(dir, entry);
    if (fs.statSync(fullPath).isDirectory()) {
      findProjectDirs(fullPath, found);
    }
  }
  
  return found;
}

/**
 * Parse CSV file into a Map of package names to Set of versions
 * Handles multiple compromised versions of the same package
 */
function parseCSV(csvPath) {
  if (!fs.existsSync(csvPath)) {
    console.error(`Error: CSV file not found at ${csvPath}`);
    process.exit(2);
  }

  const content = fs.readFileSync(csvPath, 'utf-8');
  const lines = content.split('\n');
  const compromised = new Map();

  const isVersionLike = (str) => /^\d+\.\d+/.test(str);
  const firstLine = lines[0]?.trim();
  const firstLineParts = firstLine?.split(',').map(s => s.trim()) || [];
  const startIndex = (firstLineParts[1] && isVersionLike(firstLineParts[1])) ? 0 : 1;

  for (let i = startIndex; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;

    const [packageName, version] = line.split(',').map(s => s.trim());
    if (packageName && version) {
      if (!compromised.has(packageName)) {
        compromised.set(packageName, new Set());
      }
      compromised.get(packageName).add(version);
    }
  }

  return compromised;
}

/**
 * Parse package-lock.json (npm v1-v3 formats)
 */
function parsePackageLock(content) {
  const packages = new Map();
  const lockData = JSON.parse(content);

  // v2/v3 format
  if (lockData.packages) {
    for (const [pkgPath, pkgInfo] of Object.entries(lockData.packages)) {
      if (!pkgPath || pkgPath === '') continue;

      const parts = pkgPath.split('node_modules/');
      if (parts.length > 1 && pkgInfo.version) {
        packages.set(parts[parts.length - 1], pkgInfo.version);
      }
    }
  }

  // v1 format
  if (lockData.dependencies) {
    function extractDeps(deps) {
      for (const [name, info] of Object.entries(deps)) {
        if (info.version) {
          packages.set(name, info.version);
        }
        if (info.dependencies) {
          extractDeps(info.dependencies);
        }
      }
    }
    extractDeps(lockData.dependencies);
  }

  return packages;
}

function parseYarnLock(content) {
  const packages = new Map();
  
  if (content.includes('__metadata:')) {
    const regex = /^"?(@?[^@\s"]+)@[^":\n]+(?:",\s*"[^"]+)*"?:\n\s+version:\s+"?([^"\n]+)"?/gm;
    let match;
    while ((match = regex.exec(content)) !== null) {
      packages.set(match[1], match[2]);
    }
  } else {
    const regex = /^"?(@?[^@\s"]+)@[^":\n]+(?:",\s*"[^"]+)*"?:\n\s+version\s+"([^"]+)"/gm;
    let match;
    while ((match = regex.exec(content)) !== null) {
      packages.set(match[1], match[2]);
    }
  }
  
  return packages;
}

function parsePnpmLock(content) {
  const packages = new Map();
  
  const isV6Plus = /lockfileVersion:\s*['"]?[6-9]/.test(content);
  
  if (isV6Plus) {
    const regex = /^\s+'?(@?[^@'\s]+)@([^':\s]+)'?:/gm;
    let match;
    while ((match = regex.exec(content)) !== null) {
      packages.set(match[1], match[2]);
    }
  } else {
    const regex = /^\s*\/(@?[^@\s]+)@([^:\s]+):/gm;
    let match;
    while ((match = regex.exec(content)) !== null) {
      packages.set(match[1], match[2]);
    }
  }
  
  return packages;
}

function getInstalledPackages(projectPath) {
  const lockFiles = [
    { name: 'package-lock.json', parser: parsePackageLock },
    { name: 'yarn.lock', parser: parseYarnLock },
    { name: 'pnpm-lock.yaml', parser: parsePnpmLock }
  ];

  for (const lockFile of lockFiles) {
    const lockPath = path.join(projectPath, lockFile.name);
    if (fs.existsSync(lockPath)) {
      try {
        const content = fs.readFileSync(lockPath, 'utf-8');
        return lockFile.parser(content);
      } catch (error) {
        results.issues.push(`Failed to parse ${lockFile.name}: ${error.message}`);
      }
    }
  }

  results.issues.push('No lock file found (package-lock.json, yarn.lock, or pnpm-lock.yaml)');
  return new Map();
}

function scanSingleProject(projectPath, compromised) {
  const projectResult = {
    path: path.resolve(projectPath),
    installedPackages: 0,
    matches: [],
    warnings: []
  };

  const installed = getInstalledPackages(projectPath);
  projectResult.installedPackages = installed.size;

  for (const [packageName, compromisedVersions] of compromised) {
    const installedVersion = installed.get(packageName);
    if (installedVersion) {
      if (compromisedVersions.has(installedVersion)) {
        projectResult.matches.push(`${packageName}@${installedVersion}`);
      } else {
        const badVersions = Array.from(compromisedVersions).join(', ');
        projectResult.warnings.push(`${packageName}@${installedVersion} (compromised: ${badVersions})`);
      }
    }
  }

  return projectResult;
}

function scanAllProjects(rootPath, compromised) {
  results.rootPath = path.resolve(rootPath);
  results.csvEntries = Array.from(compromised.values()).reduce((sum, set) => sum + set.size, 0);

  if (!fs.existsSync(rootPath)) {
    console.error(`Error: Path not found: ${rootPath}`);
    process.exit(2);
  }

  const projectDirs = findProjectDirs(rootPath);
  
  if (projectDirs.length === 0) {
    results.issues.push('No projects with lock files found');
    return;
  }

  for (const projectDir of projectDirs) {
    const projectResult = scanSingleProject(projectDir, compromised);
    results.projects.push(projectResult);
    results.totalPackages += projectResult.installedPackages;
    results.totalMatches.push(...projectResult.matches.map(m => `${projectResult.path}: ${m}`));
    results.warnings.push(...projectResult.warnings.map(w => `${projectResult.path}: ${w}`));
  }

  if (results.totalMatches.length > 0) {
    results.status = 'INFECTED';
  }
}

function printReport() {
  console.log('');
  console.log('Sha1-Hulud Package Scanner');
  console.log('==========================');
  console.log('');
  console.log(`Root: ${results.rootPath}`);
  console.log(`Projects scanned: ${results.projects.length}`);
  console.log(`CSV entries: ${results.csvEntries}`);
  console.log(`Total packages: ${results.totalPackages}`);
  console.log('');
  console.log(`Status: ${results.status}`);
  console.log('');

  if (results.totalMatches.length > 0) {
    console.log(`Matches: ${results.totalMatches.length}`);
    for (const match of results.totalMatches) {
      console.log(`  • ${match}`);
    }
    console.log('');
  } else {
    console.log('Matches: 0');
    console.log('');
  }

  if (results.warnings.length > 0) {
    console.log(`Warnings: ${results.warnings.length} (different version of compromised package)`);
    for (const warning of results.warnings) {
      console.log(`  • ${warning}`);
    }
    console.log('');
  }

  if (results.issues.length > 0) {
    console.log(`Issues: ${results.issues.length}`);
    for (const issue of results.issues) {
      console.log(`  • ${issue}`);
    }
    console.log('');
  }

  const timestamp = new Date().toISOString().replace('T', ' ').substring(0, 19);
  console.log(`Scan completed: ${timestamp}`);
  console.log('');

  if (results.status === 'INFECTED') {
    console.log('⚠️  INFECTED PACKAGES FOUND');
    console.log('');
    console.log('Recommended actions:');
    console.log('  1. Remove or update infected packages');
    console.log('  2. Rotate credentials (npm, GitHub, cloud)');
    console.log('  3. Review recent commits and workflows');
    console.log('');
  }
}

function main() {
  const args = process.argv.slice(2);

  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    console.log('');
    console.log('Usage: node secure-scan.js <project-path>');
    console.log('');
    console.log('Examples:');
    console.log('  node secure-scan.js .                    # Scan current directory');
    console.log('  node secure-scan.js /path/to/project     # Scan specific project');
    console.log('');
    process.exit(args.length === 0 ? 2 : 0);
  }

  const rootPath = args[0];

  const compromised = parseCSV(CSV_PATH);

  scanAllProjects(rootPath, compromised);

  printReport();

  process.exit(results.status === 'INFECTED' ? 1 : 0);
}

main();
