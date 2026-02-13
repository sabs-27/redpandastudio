/**
 * R2 Content Verification Script
 * 
 * This script verifies that:
 * 1. R2 keys exist for all file_path values in the database
 * 2. Database file_path values match actual R2 key structure
 * 3. Identifies any missing or mismatched content
 * 
 * Usage: node verify_r2_content.js
 */

import https from 'https';

const API_BASE = 'https://api.gradstudio.org';

// Colors for console output
const colors = {
  reset: '\x1b[0m',
  green: '\x1b[32m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  cyan: '\x1b[36m'
};

function log(message, color = 'reset') {
  console.log(`${colors[color]}${message}${colors.reset}`);
}

/**
 * Fetch all R2 keys from the debug endpoint
 */
function fetchR2Keys() {
  return new Promise((resolve, reject) => {
    log('\n📦 Fetching R2 keys from API...', 'cyan');
    
    https.get(`${API_BASE}/debug/r2`, (resp) => {
      let data = '';

      resp.on('data', (chunk) => {
        data += chunk;
      });

      resp.on('end', () => {
        try {
          const json = JSON.parse(data);
          const keys = json.keys || [];
          log(`✓ Found ${keys.length} R2 keys`, 'green');
          resolve(keys);
        } catch (e) {
          log(`✗ Error parsing R2 keys: ${e.message}`, 'red');
          log(`Raw response: ${data.substring(0, 200)}`, 'yellow');
          reject(e);
        }
      });
    }).on('error', (err) => {
      log(`✗ Error fetching R2 keys: ${err.message}`, 'red');
      reject(err);
    });
  });
}

/**
 * Fetch all courses and their simulations from the API
 */
function fetchCourses() {
  return new Promise((resolve, reject) => {
    log('\n📚 Fetching courses from API...', 'cyan');
    
    https.get(`${API_BASE}/api/courses`, (resp) => {
      let data = '';

      resp.on('data', (chunk) => {
        data += chunk;
      });

      resp.on('end', () => {
        try {
          const json = JSON.parse(data);
          const courses = json.courses || [];
          log(`✓ Found ${courses.length} courses`, 'green');
          resolve(courses);
        } catch (e) {
          log(`✗ Error parsing courses: ${e.message}`, 'red');
          reject(e);
        }
      });
    }).on('error', (err) => {
      log(`✗ Error fetching courses: ${err.message}`, 'red');
      reject(err);
    });
  });
}

/**
 * Fetch detailed course data including simulations
 */
function fetchCourseDetails(courseId) {
  return new Promise((resolve, reject) => {
    https.get(`${API_BASE}/api/courses/${courseId}`, (resp) => {
      let data = '';

      resp.on('data', (chunk) => {
        data += chunk;
      });

      resp.on('end', () => {
        try {
          const json = JSON.parse(data);
          resolve(json);
        } catch (e) {
          reject(e);
        }
      });
    }).on('error', (err) => {
      reject(err);
    });
  });
}

/**
 * Extract all file_path values from course data
 */
function extractFilePaths(courseData) {
  const filePaths = [];
  
  if (!courseData.sections) return filePaths;
  
  courseData.sections.forEach(section => {
    if (section.items) {
      section.items.forEach(item => {
        if (item.file_path || item.link) {
          filePaths.push({
            courseId: courseData.id,
            courseTitle: courseData.title,
            sectionTitle: section.title,
            simulationId: item.id,
            simulationTitle: item.name || item.title,
            filePath: item.file_path || item.link,
            slug: item.slug
          });
        }
      });
    }
  });
  
  return filePaths;
}

/**
 * Main verification function
 */
async function verifyR2Content() {
  try {
    log('\n🔍 Starting R2 Content Verification\n', 'blue');
    log('='.repeat(60), 'blue');
    
    // Step 1: Fetch R2 keys
    const r2Keys = await fetchR2Keys();
    const r2KeySet = new Set(r2Keys);
    
    // Step 2: Fetch courses
    const courses = await fetchCourses();
    
    // Step 3: Fetch detailed data for each course
    log('\n📖 Fetching detailed course data...', 'cyan');
    const allFilePaths = [];
    
    for (const course of courses) {
      try {
        const courseData = await fetchCourseDetails(course.id);
        const filePaths = extractFilePaths(courseData);
        allFilePaths.push(...filePaths);
        log(`  ✓ ${course.title}: ${filePaths.length} simulations`, 'green');
      } catch (err) {
        log(`  ✗ ${course.title}: Error - ${err.message}`, 'red');
      }
    }
    
    log(`\n✓ Total simulations found: ${allFilePaths.length}`, 'green');
    
    // Step 4: Verify each file_path exists in R2
    log('\n🔎 Verifying file paths against R2 keys...\n', 'cyan');
    
    const results = {
      found: [],
      missing: [],
      mismatched: []
    };
    
    allFilePaths.forEach(item => {
      const filePath = item.filePath;
      
      if (!filePath) {
        results.mismatched.push({
          ...item,
          issue: 'No file_path in API response'
        });
        return;
      }
      
      // Check if exact match exists
      if (r2KeySet.has(filePath)) {
        results.found.push(item);
        return;
      }
      
      // Check for variations (case-insensitive, with/without leading slash)
      const variations = [
        filePath,
        filePath.toLowerCase(),
        filePath.replace(/^\/+/, ''), // Remove leading slashes
        `/${filePath}`.replace(/\/+/g, '/'), // Add leading slash
        filePath.replace(/\/index\.html$/, ''), // Without index.html
        filePath.replace(/\/index\.html$/, '/index.html') // Ensure index.html
      ];
      
      const found = variations.some(v => r2KeySet.has(v));
      
      if (found) {
        const matchingKey = variations.find(v => r2KeySet.has(v));
        results.mismatched.push({
          ...item,
          issue: `Path mismatch (found as: ${matchingKey})`,
          expected: filePath,
          actual: matchingKey
        });
      } else {
        results.missing.push(item);
      }
    });
    
    // Step 5: Report results
    log('\n' + '='.repeat(60), 'blue');
    log('\n📊 VERIFICATION RESULTS\n', 'blue');
    
    log(`✓ Found in R2: ${results.found.length}`, 'green');
    log(`✗ Missing from R2: ${results.missing.length}`, results.missing.length > 0 ? 'red' : 'green');
    log(`⚠ Path mismatches: ${results.mismatched.length}`, results.mismatched.length > 0 ? 'yellow' : 'green');
    
    // Show missing files
    if (results.missing.length > 0) {
      log('\n❌ MISSING FILES IN R2:\n', 'red');
      results.missing.forEach(item => {
        log(`  Course: ${item.courseTitle}`, 'yellow');
        log(`  Section: ${item.sectionTitle}`, 'yellow');
        log(`  Simulation: ${item.simulationTitle}`, 'yellow');
        log(`  Expected path: ${item.filePath}`, 'red');
        log(`  Slug: ${item.slug}`, 'yellow');
        log('');
      });
    }
    
    // Show mismatched paths
    if (results.mismatched.length > 0) {
      log('\n⚠ PATH MISMATCHES:\n', 'yellow');
      results.mismatched.forEach(item => {
        log(`  Course: ${item.courseTitle}`, 'yellow');
        log(`  Simulation: ${item.simulationTitle}`, 'yellow');
        log(`  Database: ${item.expected || item.filePath}`, 'red');
        if (item.actual) {
          log(`  R2 Key: ${item.actual}`, 'green');
        } else {
          log(`  Issue: ${item.issue}`, 'red');
        }
        log('');
      });
    }
    
    // Show R2 keys that don't match any database entries
    log('\n🔍 Checking for orphaned R2 keys (not in database)...\n', 'cyan');
    const simulationKeys = r2Keys.filter(k => k.startsWith('simulations/'));
    const dbPaths = new Set(allFilePaths.map(item => item.filePath).filter(Boolean));
    
    const orphaned = simulationKeys.filter(key => {
      // Check exact match and variations
      return !dbPaths.has(key) && 
             !dbPaths.has(key.toLowerCase()) &&
             !dbPaths.has(key.replace(/^\/+/, '')) &&
             !dbPaths.has(`/${key}`.replace(/\/+/g, '/'));
    });
    
    if (orphaned.length > 0) {
      log(`⚠ Found ${orphaned.length} R2 keys not in database:\n`, 'yellow');
      orphaned.slice(0, 20).forEach(key => {
        log(`  ${key}`, 'yellow');
      });
      if (orphaned.length > 20) {
        log(`  ... and ${orphaned.length - 20} more`, 'yellow');
      }
    } else {
      log('✓ No orphaned R2 keys found', 'green');
    }
    
    // Summary
    log('\n' + '='.repeat(60), 'blue');
    log('\n📋 SUMMARY\n', 'blue');
    log(`Total R2 keys: ${r2Keys.length}`, 'cyan');
    log(`Total simulations in DB: ${allFilePaths.length}`, 'cyan');
    log(`✓ Verified: ${results.found.length}`, 'green');
    log(`✗ Missing: ${results.missing.length}`, results.missing.length > 0 ? 'red' : 'green');
    log(`⚠ Mismatched: ${results.mismatched.length}`, results.mismatched.length > 0 ? 'yellow' : 'green');
    log(`⚠ Orphaned: ${orphaned.length}`, orphaned.length > 0 ? 'yellow' : 'green');
    
    if (results.missing.length === 0 && results.mismatched.length === 0) {
      log('\n✅ All content verified successfully!', 'green');
    } else {
      log('\n⚠️  Action required: Some content needs attention', 'yellow');
    }
    
  } catch (error) {
    log(`\n✗ Fatal error: ${error.message}`, 'red');
    console.error(error);
    process.exit(1);
  }
}

// Run verification
verifyR2Content();
