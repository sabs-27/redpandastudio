
const fs = require('fs');
const path = require('path');

const filePath = path.join(__dirname, 'index.html');
const content = fs.readFileSync(filePath, 'utf8');

const lines = content.split('\n');
console.log(`Total lines: ${lines.length}`);

let foundMock = false;
let foundApi = false;

for (let i = 0; i < lines.length; i++) {
    if (lines[i].toLowerCase().includes('use_mock_data')) {
        console.log(`Found USE_MOCK_DATA at line ${i + 1}: ${lines[i].trim()}`);
        foundMock = true;
    }
    if (lines[i].includes('API_CONFIG')) {
        console.log(`Found API_CONFIG at line ${i + 1}: ${lines[i].trim()}`);
        foundApi = true;
    }
}

if (!foundMock) console.log('USE_MOCK_DATA not found.');
if (!foundApi) console.log('API_CONFIG not found.');
