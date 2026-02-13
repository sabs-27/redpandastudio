-- SQL Queries to Check Database file_path Values
-- Run these queries in your Cloudflare D1 database to verify file_path values

-- 1. Count simulations with file_path
SELECT 
    COUNT(*) as total_simulations,
    COUNT(file_path) as with_file_path,
    COUNT(*) - COUNT(file_path) as missing_file_path
FROM simulations
WHERE is_deleted = 0;

-- 2. Show all file_path values grouped by course
SELECT 
    c.title as course_title,
    c.id as course_id,
    COUNT(sim.id) as simulation_count,
    COUNT(sim.file_path) as with_file_path,
    GROUP_CONCAT(DISTINCT sim.file_path) as sample_paths
FROM courses c
LEFT JOIN sections sec ON c.id = sec.course_id AND sec.is_deleted = 0
LEFT JOIN simulations sim ON sec.id = sim.section_id AND sim.is_deleted = 0
WHERE c.is_active = 1 AND c.is_deleted = 0
GROUP BY c.id, c.title
ORDER BY c.title;

-- 3. Show simulations missing file_path
SELECT 
    c.title as course_title,
    sec.title as section_title,
    sim.id as simulation_id,
    sim.slug,
    sim.title as simulation_title,
    sim.file_path,
    sim.has_simulation
FROM simulations sim
JOIN sections sec ON sim.section_id = sec.id
JOIN courses c ON sim.course_id = c.id
WHERE sim.is_deleted = 0 
  AND (sim.file_path IS NULL OR sim.file_path = '')
ORDER BY c.title, sec.title, sim.display_order;

-- 4. Show file_path patterns to verify structure
SELECT 
    sim.file_path,
    COUNT(*) as count,
    GROUP_CONCAT(sim.title, ', ') as titles
FROM simulations sim
WHERE sim.is_deleted = 0 AND sim.file_path IS NOT NULL
GROUP BY sim.file_path
ORDER BY count DESC, sim.file_path
LIMIT 50;

-- 5. Check for file_path format issues
SELECT 
    sim.id,
    sim.slug,
    sim.title,
    sim.file_path,
    CASE 
        WHEN sim.file_path NOT LIKE 'simulations/%' THEN 'Missing simulations/ prefix'
        WHEN sim.file_path NOT LIKE 'simulations/%/index.html' 
         AND sim.file_path NOT LIKE 'simulations/%/%' THEN 'Unexpected format'
        WHEN sim.file_path LIKE '%//%' THEN 'Double slashes'
        WHEN sim.file_path LIKE '% %' THEN 'Contains spaces'
        ELSE 'OK'
    END as format_check
FROM simulations sim
WHERE sim.is_deleted = 0 
  AND sim.file_path IS NOT NULL
  AND (
    sim.file_path NOT LIKE 'simulations/%' OR
    sim.file_path LIKE '%//%' OR
    sim.file_path LIKE '% %'
  )
ORDER BY sim.file_path;

-- 6. Get expected R2 key structure for a specific course
SELECT 
    c.title as course_title,
    sec.title as section_title,
    sim.slug,
    sim.title as simulation_title,
    sim.file_path as current_file_path,
    CONCAT('simulations/', c.id, '/', sim.slug, '/index.html') as expected_file_path,
    CASE 
        WHEN sim.file_path = CONCAT('simulations/', c.id, '/', sim.slug, '/index.html') 
        THEN '✓ Match'
        ELSE '✗ Mismatch'
    END as status
FROM simulations sim
JOIN sections sec ON sim.section_id = sec.id
JOIN courses c ON sim.course_id = c.id
WHERE sim.is_deleted = 0 
  AND sim.has_simulation = 1
ORDER BY c.title, sec.title, sim.display_order
LIMIT 100;
