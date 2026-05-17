
"use client";

import Link from "next/link";
import Globe3D from "@/components/Globe3D";
import ParallaxFingerprint from "@/components/ParallaxFingerprint";

export default function LandingPage() {
  return (
    <>
      <style dangerouslySetInnerHTML={{ __html: `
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
      `}} />
      
{/* TopNavBar */}
<nav className="rounded-full mt-6 mx-auto w-[90%] max-width sticky top-6 z-50 bg-white/5 backdrop-blur-xl border border-white/10 shadow-[0_0_20px_rgba(0,242,255,0.1)] flex justify-between items-center px-8 py-3">
<div className="flex items-center gap-2">
<span className="material-symbols-outlined text-primary-container" style={{"fontVariationSettings":"'FILL' 1"}}>shield</span>
<span className="font-headline-lg text-headline-lg font-bold text-on-surface">CyberShield</span>
</div>
<div className="hidden md:flex items-center gap-8">
<a className="font-body-md text-body-md text-primary font-bold hover:text-primary transition-all duration-150" href="#">Solutions</a>
<a className="font-body-md text-body-md text-on-surface-variant hover:text-primary transition-all duration-150" href="#">Platform</a>
<a className="font-body-md text-body-md text-on-surface-variant hover:text-primary transition-all duration-150" href="#">Enterprise</a>
<a className="font-body-md text-body-md text-on-surface-variant hover:text-primary transition-all duration-150" href="#">Docs</a>
</div>
<div className="flex items-center gap-4">
<button className="hidden sm:block font-body-md text-body-md text-on-surface-variant hover:text-primary transition-all duration-150 active:scale-95">Login</button>
<button className="bg-white text-black px-6 py-2 rounded-full font-bold hover:shadow-[0_0_15px_rgba(0,242,255,0.5)] transition-all duration-150 active:scale-95">Get Started</button>
</div>
</nav>
{/* Hero Section */}
<section className="relative pt-32 pb-20 px-margin-mobile md:px-margin-desktop overflow-hidden min-h-screen flex flex-col items-center justify-center text-center">
{/* 3D Global Placeholder / Background Glow */}
<div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[1200px] h-[1200px] hero-glow z-0 pointer-events-none"></div>
<div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[800px] h-[800px] z-0 pointer-events-none"><Globe3D /></div>
<div className="relative z-10 max-w-4xl mx-auto space-y-8">
<div className="inline-block px-4 py-1.5 rounded-full border border-primary-container/20 bg-primary-container/5 backdrop-blur-md">
<span className="font-label-mono text-label-mono text-primary-container uppercase tracking-widest">NEXT-GEN DEFENSE PROTOCOL</span>
</div>
<h1 className="font-headline-xl text-headline-xl md:text-[80px] leading-[1] text-on-surface tracking-tighter">
                Rock-solid security, <br/>
<span className="text-transparent bg-clip-text bg-gradient-to-r from-primary-container to-white">everywhere.</span>
</h1>
<p className="text-on-surface-variant text-xl max-w-2xl mx-auto leading-relaxed">
                Experience absolute precision in threat detection. CyberShield provides enterprise-grade infrastructure protection with a zero-latency command deck.
            </p>
<div className="flex flex-col sm:flex-row items-center justify-center gap-6 pt-4">
<Link href="/dashboard"><button className="w-full sm:w-auto px-10 py-4 bg-white text-black font-headline-lg rounded-full hover:scale-105 hover:shadow-[0_0_30px_rgba(0,242,255,0.4)] transition-all duration-300">Deploy Shield</button></Link>
<button className="w-full sm:w-auto px-10 py-4 border border-white text-white font-headline-lg rounded-full hover:bg-white/10 transition-all duration-300">
                    View Network
                </button>
</div>
</div>
</section>
{/* Social Proof */}
<section className="py-20 border-y border-outline-variant/30 bg-surface-container-lowest/50">
<div className="max-width mx-auto px-margin-mobile md:px-margin-desktop">
<p className="text-center font-label-mono text-label-mono text-on-surface-variant/60 mb-12 uppercase">TRUSTED BY GLOBAL ENTERPRISES</p>
<div className="logo-cloud flex flex-wrap justify-center items-center gap-12 md:gap-24 opacity-50">
<img alt="NVIDIA Logo" className="h-8 object-contain" data-alt="The NVIDIA logo in a minimalist, flat grayscale style, presented on a dark background as part of a premium corporate partnership display." src="https://lh3.googleusercontent.com/aida-public/AB6AXuDFK9Dh5b05Hw2h72Nk1n2qiep87bZR-yEq3aW6WObt6TVhLT20DQHhiWg3y4lhDPgTByfjzM8Em73xP_udd5wOsOC9o5T2-E2x0aRaD7o5_iyEWeuANvu6W-Lh_m1AqBrL2eJ_lblnnN8VMoDpjCcjtuYd_TGcb_64UYydI_eiRSArtxv7U2xV_b39WctV8rYiv_OzrzcIODBLcHFSwsVu4EsJtM1PBb-aevp695OxEv2K8kjbAapzFcHg2kQZ4k7B_nGPey6VXK3H"/>
<img alt="Accenture Logo" className="h-6 object-contain" data-alt="The Accenture logo in a clean, monochromatic grayscale aesthetic, positioned professionally against a deep black background in a high-end UI layout." src="https://lh3.googleusercontent.com/aida-public/AB6AXuCsjYJGarqlcKzECvCnUoCy5DgdRSIzHMM_ZGN26Q0wxJ7e2e8RK9PQukzFRQafcSkS-x-y3J5npv5vG_OrXaACz0ukqMu_ScTozvk3y0stoT0D8xnRy7bI3kv0eTw3Rdy2p4GfVM12sYwwa8Zu05IzRc6t6dEIcomJ2oHFcVdAw8xW6oBoRyl2nSFW83edk-0_TwfT93pByQSPKWUSPdwYs3BxQCE4staqaS6JjY06MvZoXMjRmLWgWn_VvAJBmAAvJh8kk9phndvS"/>
<img alt="Microsoft Logo" className="h-6 object-contain" data-alt="A minimalist grayscale rendition of the Microsoft square logo, designed for high-contrast dark-mode professional environments and enterprise trust sections." src="https://lh3.googleusercontent.com/aida-public/AB6AXuBNgg1G9gl_JOPwLIJRTff7GkdHbNBeLRHbEVwCGit-LQ8LE5hl2HiKdP0iuCkhDiPRq9A0HndaCKioaVAj8hGaadZjV8aDC-xJLl5uh6awc8Vikw4rWUR30v8X6c09d2KH7VdkkPzoF5miMgBXBVspU_bQch1NORCxliiqXk27qU3o4ceMQDvHvlJqvuQoCH0YuD_W8UCp_eVTbrLh6INaPx9x9b30HKVX9W58vxnZLAjg7wneKd56SB3duvEm85KJCDVZJfMGVHjs"/>
<img alt="Intel Logo" className="h-10 object-contain" data-alt="The iconic Intel corporate logo rendered in a subtle, desaturated silver-gray, floating on a black tech-focused background for a premium business aesthetic." src="https://lh3.googleusercontent.com/aida-public/AB6AXuA2JrTLp2DQvX1OYXIQsXy-xHI3K_-rIEeGHedsr2mBAtb1d_E4SMTkAUeyUi20FrggHqq1RDgAHBKektbN1K2qiEm1W84LgBOWd2l2JLX15w8LAUXerLWNyCr9i7_nKVP2Bh43-whNdnYxWEOVIzrv4viIu3eou7xBLXuSqZ-1tGVhrI2bHzkMITC_WbXwtD8tXVwSDGwLifIEWjXgOApvPyvjPZS2amDMneylglQp0sB_9XQcHstpuODOlHaymUrWl5RK-IRND7QW"/>
<img alt="Amazon Logo" className="h-6 object-contain" data-alt="A clean, white-on-black grayscale version of the Amazon logo, emphasizing clarity and corporate strength within a sophisticated modern web layout." src="https://lh3.googleusercontent.com/aida-public/AB6AXuD4U-mSE42jOTR6y-ArCnrqaVPpufWDMEeywQmz3fK-DZ5RiYyLe_P3Rvj5oQRTXEak5zOcuoEZVnEK387iAwqMlRAjSDJ4cOiGUZaolGyH8hXdWSIgkHtisK9x7mHLii54_CFhVCb1O8WxbydDOEw7vVZgBtpHwwA62q5dlYlxz2sQqZVTgDUJVja_eKMj8ZW7GlDCwGYAusi1-5IKF5XwSRaXSv_NKlKl-B9b3Ri7at8U_-tFbETQYKzDnPxISLdktIEA2anMiHhu"/>
</div>
</div>
</section>
{/* Feature Grid */}
<section className="py-32 px-margin-mobile md:px-margin-desktop max-width mx-auto">
<div className="mb-16">
<span className="font-label-mono text-label-mono text-primary-container mb-4 block">CORE CAPABILITIES</span>
<h2 className="font-headline-xl text-headline-xl text-on-surface">Precision instruments for total defense.</h2>
</div>
<div className="grid grid-cols-1 md:grid-cols-2 gap-gutter">
{/* Card 1 */}
<div className="glass-card p-10 rounded-xl space-y-6">
<div className="w-12 h-12 rounded-lg bg-primary-container/10 border border-primary-container/30 flex items-center justify-center">
<span className="material-symbols-outlined text-primary-container" style={{"fontVariationSettings":"'FILL' 1"}}>biotech</span>
</div>
<h3 className="font-headline-lg text-headline-lg text-on-surface">Adaptive Threat Analysis</h3>
<p className="text-on-surface-variant leading-relaxed">
                    Utilizing machine learning models to predict and neutralize emerging vulnerabilities before they penetrate your perimeter.
                </p>
<div className="pt-4 border-t border-white/10 flex items-center gap-2 text-primary-container font-bold cursor-pointer group">
<span>Learn about AI protocols</span>
<span className="material-symbols-outlined transition-transform group-hover:translate-x-1">arrow_forward</span>
</div>
</div>
{/* Card 2 */}
<div className="glass-card p-10 rounded-xl space-y-6">
<div className="w-12 h-12 rounded-lg bg-primary-container/10 border border-primary-container/30 flex items-center justify-center">
<span className="material-symbols-outlined text-primary-container" style={{"fontVariationSettings":"'FILL' 1"}}>terminal</span>
</div>
<h3 className="font-headline-lg text-headline-lg text-on-surface">Zero-Latency Command</h3>
<p className="text-on-surface-variant leading-relaxed">
                    A unified dashboard that gives you total oversight of global assets in real-time, with sub-millisecond response triggers.
                </p>
<div className="pt-4 border-t border-white/10 flex items-center gap-2 text-primary-container font-bold cursor-pointer group">
<span>Explore the dashboard</span>
<span className="material-symbols-outlined transition-transform group-hover:translate-x-1">arrow_forward</span>
</div>
</div>
{/* Card 3 */}
<div className="glass-card p-10 rounded-xl space-y-6">
<div className="w-12 h-12 rounded-lg bg-primary-container/10 border border-primary-container/30 flex items-center justify-center">
<span className="material-symbols-outlined text-primary-container" style={{"fontVariationSettings":"'FILL' 1"}}>cloud_done</span>
</div>
<h3 className="font-headline-lg text-headline-lg text-on-surface">Edge-Cloud Resilience</h3>
<p className="text-on-surface-variant leading-relaxed">
                    Distributed security architecture that maintains operational integrity even under heavy DDoS or infrastructure failure.
                </p>
<div className="pt-4 border-t border-white/10 flex items-center gap-2 text-primary-container font-bold cursor-pointer group">
<span>Deployment strategy</span>
<span className="material-symbols-outlined transition-transform group-hover:translate-x-1">arrow_forward</span>
</div>
</div>
{/* Card 4 */}
<div className="glass-card p-10 rounded-xl space-y-6">
<div className="w-12 h-12 rounded-lg bg-primary-container/10 border border-primary-container/30 flex items-center justify-center">
<span className="material-symbols-outlined text-primary-container" style={{"fontVariationSettings":"'FILL' 1"}}>vpn_key</span>
</div>
<h3 className="font-headline-lg text-headline-lg text-on-surface">Quantum-Grade Encryption</h3>
<p className="text-on-surface-variant leading-relaxed">
                    End-to-end encryption protocols that are theoretically unbreakable, ensuring your sensitive data remains yours alone.
                </p>
<div className="pt-4 border-t border-white/10 flex items-center gap-2 text-primary-container font-bold cursor-pointer group">
<span>Security standards</span>
<span className="material-symbols-outlined transition-transform group-hover:translate-x-1">arrow_forward</span>
</div>
</div>
</div>
</section>
{/* Parallax Section */}
<section className="relative h-[80vh] overflow-hidden flex items-center justify-center bg-black">
<div className="absolute inset-0 z-0 opacity-40">
<ParallaxFingerprint />
</div>
<div className="relative z-10 text-center space-y-6 px-4">
<h2 className="font-headline-xl text-headline-xl md:text-[64px] text-white tracking-tighter">Your Identity, Locked.</h2>
<p className="text-primary-container font-stats-lg text-stats-lg">99.9999% VERIFICATION ACCURACY</p>
<div className="h-1 w-24 bg-primary-container mx-auto rounded-full cyber-glow-border"></div>
</div>
</section>
{/* CTA Section */}
<section className="py-32 px-margin-mobile md:px-margin-desktop text-center relative overflow-hidden">
<div className="absolute -bottom-20 left-1/2 -translate-x-1/2 w-full max-w-4xl h-96 hero-glow -z-10"></div>
<div className="max-w-3xl mx-auto space-y-10">
<h2 className="font-headline-xl text-headline-xl text-white">Ready to secure your future?</h2>
<p className="text-on-surface-variant text-lg">Join the 4,000+ organizations already utilizing the CyberShield command deck to protect their digital assets.</p>
<div className="flex flex-col sm:flex-row gap-4 justify-center">
<button className="px-12 py-5 bg-white text-black font-bold rounded-full hover:shadow-[0_0_20px_rgba(255,255,255,0.4)] transition-all">Get Started Free</button>
<button className="px-12 py-5 border border-outline text-white font-bold rounded-full hover:bg-white/5 transition-all">Speak to Sales</button>
</div>
</div>
</section>
{/* Footer */}
<footer className="w-full py-12 px-margin-desktop border-t border-outline-variant bg-background">
<div className="max-width mx-auto flex flex-col md:flex-row justify-between items-center gap-unit">
<div className="flex flex-col items-center md:items-start gap-4">
<div className="flex items-center gap-2">
<span className="material-symbols-outlined text-primary-container">shield</span>
<span className="font-headline-lg text-headline-lg text-on-surface">CyberShield</span>
</div>
<p className="font-label-mono text-label-mono uppercase text-on-surface-variant">© 2024 CyberShield. All rights reserved.</p>
</div>
<div className="flex flex-wrap justify-center gap-8 py-8 md:py-0">
<a className="font-label-mono text-label-mono uppercase text-on-surface-variant hover:text-primary transition-colors duration-150" href="#">Privacy Policy</a>
<a className="font-label-mono text-label-mono uppercase text-on-surface-variant hover:text-primary transition-colors duration-150" href="#">Terms of Service</a>
<a className="font-label-mono text-label-mono uppercase text-on-surface-variant hover:text-primary transition-colors duration-150" href="#">Compliance</a>
<a className="font-label-mono text-label-mono uppercase text-on-surface-variant hover:text-primary transition-colors duration-150" href="#">Contact</a>
</div>
<div className="flex gap-4">
<div className="w-10 h-10 rounded-full border border-outline-variant flex items-center justify-center hover:border-primary-container cursor-pointer transition-colors">
<span className="material-symbols-outlined text-sm">language</span>
</div>
<div className="w-10 h-10 rounded-full border border-outline-variant flex items-center justify-center hover:border-primary-container cursor-pointer transition-colors">
<span className="material-symbols-outlined text-sm">security</span>
</div>
</div>
</div>
</footer>

    </>
  );
}
