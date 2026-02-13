
const https = require('https');

https.get('https://api.gradstudio.org/debug/r2', (resp) => {
    let data = '';

    resp.on('data', (chunk) => {
        data += chunk;
    });

    resp.on('end', () => {
        try {
            const json = JSON.parse(data);
            console.log('Total keys:', json.keys.length);
            console.log('First 20 keys:');
            console.log(JSON.stringify(json.keys.slice(0, 20), null, 2));
        } catch (e) {
            console.error('Error parsing JSON:', e.message);
            console.log('Raw data preview:', data.substring(0, 200));
        }
    });

}).on("error", (err) => {
    console.log("Error: " + err.message);
});
