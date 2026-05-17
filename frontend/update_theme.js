const fs = require('fs');
const content = fs.readFileSync('stitch_ui_jsx.txt', 'utf8');
const match = content.match(/tailwind\.config = (\{[\s\S]*?\})\s*<\/script>/);
if (match) {
  const configStr = match[1].replace(/'/g, '"');
  // Hacky eval to parse
  let config;
  eval('config = ' + configStr);
  const theme = config.theme.extend;
  let css = '\n@theme {\n';
  
  if (theme.colors) {
    for (const [k, v] of Object.entries(theme.colors)) {
      css += `  --color-${k}: ${v};\n`;
    }
  }
  if (theme.borderRadius) {
    for (const [k, v] of Object.entries(theme.borderRadius)) {
      if (k === 'DEFAULT') {
        css += `  --radius: ${v};\n`;
      } else {
        css += `  --radius-${k}: ${v};\n`;
      }
    }
  }
  if (theme.spacing) {
    for (const [k, v] of Object.entries(theme.spacing)) {
      css += `  --spacing-${k}: ${v};\n`;
    }
  }
  if (theme.fontFamily) {
    for (const [k, v] of Object.entries(theme.fontFamily)) {
      css += `  --font-${k}: ${v.join(', ')};\n`;
    }
  }
  if (theme.fontSize) {
    for (const [k, v] of Object.entries(theme.fontSize)) {
      css += `  --text-${k}: ${v[0]};\n`;
      css += `  --text-${k}--line-height: ${v[1].lineHeight};\n`;
      css += `  --text-${k}--letter-spacing: ${v[1].letterSpacing};\n`;
      css += `  --text-${k}--font-weight: ${v[1].fontWeight};\n`;
    }
  }
  
  css += '}\n';
  css += `
body {
    background-color: #000000;
    color: #e5e2e1;
    overflow-x: hidden;
}
  `;
  
  fs.appendFileSync('app/globals.css', css);
  console.log('Appended theme to globals.css');
} else {
  console.log('Config not found');
}
