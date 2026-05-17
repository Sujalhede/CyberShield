const fs = require('fs');

let newContent = fs.readFileSync('stitch_ui_jsx.txt', 'utf8');

// replace 3D placeholder with Globe3D
newContent = newContent.replace(
  /<div className="absolute top-1\/2 left-1\/2 -translate-x-1\/2 -translate-y-1\/2 w-\[800px\] h-\[800px\] z-0 opacity-20 pointer-events-none">[\s\S]*?<\/div>\s*<\/div>/,
  '<div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[800px] h-[800px] z-0 pointer-events-none"><Globe3D /></div></div>'
);

newContent = newContent.replace(
  /<div className="absolute top-1\/2 left-1\/2 -translate-x-1\/2 -translate-y-1\/2 w-\[800px\] h-\[800px\] z-0 opacity-20 pointer-events-none">\s*<div className="w-full h-full rounded-full border border-primary-container\/30 animate-\[spin_20s_linear_infinite\]"><\/div>\s*<div className="absolute inset-20 rounded-full border border-primary-container\/20 animate-\[spin_30s_linear_infinite_reverse\]"><\/div>\s*<\/div>/,
  '<div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[800px] h-[800px] z-0 pointer-events-none"><Globe3D /></div>'
);

// replace ParallaxFingerprint
newContent = newContent.replace(
  /<img alt="Security Fingerprint" className="w-full h-full object-contain scale-150 floating-element" src="data:image\/png;base64,[^"]+"\/>/,
  '<ParallaxFingerprint />'
);

// update Link
newContent = newContent.replace(
  /<button className="w-full sm:w-auto px-10 py-4 bg-white text-black font-headline-lg rounded-full hover:scale-105 hover:shadow-\[0_0_30px_rgba\(0,242,255,0\.4\)\] transition-all duration-300">\s*Deploy Shield\s*<\/button>/,
  '<Link href="/dashboard"><button className="w-full sm:w-auto px-10 py-4 bg-white text-black font-headline-lg rounded-full hover:scale-105 hover:shadow-[0_0_30px_rgba(0,242,255,0.4)] transition-all duration-300">Deploy Shield</button></Link>'
);

const finalJsx = `
"use client";

import Link from "next/link";
import Globe3D from "@/components/Globe3D";
import ParallaxFingerprint from "@/components/ParallaxFingerprint";

export default function LandingPage() {
  return (
    <>
      <style dangerouslySetInnerHTML={{ __html: \`
        .glass-card {
            background: rgba(255, 255, 255, 0.05);
            backdrop-filter: blur(24px);
            border: 1px solid rgba(0, 242, 255, 0.2);
            transition: all 150ms linear;
        }
        .glass-card:hover {
            transform: translateY(-8px);
            box-shadow: 0 0 20px rgba(0, 242, 255, 0.2);
            border-color: rgba(0, 242, 255, 0.6);
        }
        .hero-glow {
            background: radial-gradient(circle at center, rgba(0, 242, 255, 0.15) 0%, transparent 70%);
            filter: blur(60px);
        }
        .cyber-glow-border {
            box-shadow: 0 0 8px rgba(0, 242, 255, 0.3);
        }
        .parallax-container {
            perspective: 1000px;
        }
        .logo-cloud img {
            filter: grayscale(100%) opacity(50%);
            transition: all 0.3s ease;
        }
        .logo-cloud img:hover {
            filter: grayscale(0%) opacity(100%);
        }
        @keyframes subtle-float {
            0%, 100% { transform: translateY(0); }
            50% { transform: translateY(-20px); }
        }
        .floating-element {
            animation: subtle-float 6s ease-in-out infinite;
        }
      \`}} />
      ${newContent.replace(/[\s\S]*<body[^>]*>/i, '').replace(/<\/body>[\s\S]*/i, '')}
    </>
  );
}
`;

fs.writeFileSync('app/page.tsx', finalJsx);
console.log("Done");
