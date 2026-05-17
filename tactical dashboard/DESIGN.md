---
name: CyberShield Tactical
colors:
  surface: '#131313'
  surface-dim: '#131313'
  surface-bright: '#393939'
  surface-container-lowest: '#0e0e0e'
  surface-container-low: '#1b1b1b'
  surface-container: '#1f1f1f'
  surface-container-high: '#2a2a2a'
  surface-container-highest: '#353535'
  on-surface: '#e2e2e2'
  on-surface-variant: '#b9cacb'
  inverse-surface: '#e2e2e2'
  inverse-on-surface: '#303030'
  outline: '#849495'
  outline-variant: '#3a494b'
  surface-tint: '#00dbe7'
  primary: '#e1fdff'
  on-primary: '#00363a'
  primary-container: '#00f2ff'
  on-primary-container: '#006a71'
  inverse-primary: '#00696f'
  secondary: '#ffb3b2'
  on-secondary: '#680012'
  secondary-container: '#ff525c'
  on-secondary-container: '#5b000f'
  tertiary: '#fcf5ff'
  on-tertiary: '#3c0090'
  tertiary-container: '#e3d4ff'
  on-tertiary-container: '#7318ff'
  error: '#ffb4ab'
  on-error: '#690005'
  error-container: '#93000a'
  on-error-container: '#ffdad6'
  primary-fixed: '#74f5ff'
  primary-fixed-dim: '#00dbe7'
  on-primary-fixed: '#002022'
  on-primary-fixed-variant: '#004f54'
  secondary-fixed: '#ffdad8'
  secondary-fixed-dim: '#ffb3b2'
  on-secondary-fixed: '#410008'
  on-secondary-fixed-variant: '#92001e'
  tertiary-fixed: '#e9ddff'
  tertiary-fixed-dim: '#d1bcff'
  on-tertiary-fixed: '#23005b'
  on-tertiary-fixed-variant: '#5700c9'
  background: '#131313'
  on-background: '#e2e2e2'
  surface-variant: '#353535'
typography:
  display-lg:
    fontFamily: Geist
    fontSize: 48px
    fontWeight: '700'
    lineHeight: '1.1'
    letterSpacing: -0.02em
  headline-md:
    fontFamily: Geist
    fontSize: 24px
    fontWeight: '600'
    lineHeight: '1.2'
    letterSpacing: 0.02em
  body-main:
    fontFamily: Geist
    fontSize: 16px
    fontWeight: '400'
    lineHeight: '1.5'
    letterSpacing: 0em
  data-terminal:
    fontFamily: JetBrains Mono
    fontSize: 14px
    fontWeight: '500'
    lineHeight: '1.4'
    letterSpacing: 0em
  label-caps:
    fontFamily: JetBrains Mono
    fontSize: 11px
    fontWeight: '700'
    lineHeight: '1'
    letterSpacing: 0.1em
  code-sm:
    fontFamily: JetBrains Mono
    fontSize: 12px
    fontWeight: '400'
    lineHeight: '1.2'
spacing:
  unit: 4px
  gutter: 16px
  margin: 24px
  container-max: 1920px
  density: compact
---

## Brand & Style

This design system is engineered for high-stakes environments where rapid data processing and threat neutralization are paramount. The brand personality is clinical, authoritative, and advanced, evoking the sensation of a mission-critical command deck. It targets cybersecurity professionals, system architects, and defense analysts who require a "heads-up display" (HUD) experience.

The visual style blends **Glassmorphism** with **Futuristic Minimalism**. By utilizing a pure black foundation, the interface achieves maximum contrast for luminous elements, ensuring that critical alerts are impossible to miss. The aesthetic relies on the interplay between deep transparency, neon luminescence, and rhythmic pulse animations to signal system vitality and urgent intelligence updates.

## Colors

The palette is anchored in a true **Pure Black (#000000)** to eliminate visual noise and anchor the glass layers. 

- **Primary Electric Cyan (#00f2ff):** Used for active states, primary call-to-actions, and data visualizations. It should be applied with an outer glow (drop-shadow) to simulate a light-emitting phosphor display.
- **Alert Red (#ff003c):** Reserved exclusively for critical threats, breaches, and destructive actions. 
- **System Purple (#7000ff):** Used for secondary technical metrics or encrypted data streams.
- **Glass Surfaces:** Semi-transparent layers that utilize `backdrop-blur-3xl` to maintain legibility over dense background data. Borders use a subtle cyan tint to define the edges of the glass containers.

## Typography

This design system utilizes a dual-font strategy to balance modern aesthetic appeal with technical precision. 

**Geist** is the primary typeface for administrative tasks, navigation, and high-level summaries. Its clean, geometric sans-serif nature provides a sophisticated "pro" look that remains legible under heavy blur effects.

**JetBrains Mono** is the functional backbone of the system. It is used for all technical data, IP addresses, log streams, and micro-labels. The monospaced nature ensures that columns of changing numbers remain stable and easy to scan vertically. All technical labels should be set in uppercase with increased letter-spacing to reinforce the tactical HUD aesthetic.

## Layout & Spacing

The layout follows a **dense fluid grid** optimized for widescreen 1440p and 4K displays common in Security Operations Centers. A 12-column grid is used with minimal gutters to maximize data density.

- **Desktop:** 12-column grid, 16px gutters, 24px outer margins.
- **Tablet:** 8-column grid, 12px gutters, 16px outer margins.
- **Mobile:** 4-column grid, 8px gutters, 12px outer margins.

Spacing is based on a **4px base unit**. Component internals should favor "Compact" padding to allow more information to be displayed on a single screen without scrolling. Use modular panels (Glass Containers) to group related data streams, ensuring the most critical metrics occupy the top-left or center visual fields.

## Elevation & Depth

In this system, depth is achieved through **Glassmorphism** and **Luminance**, rather than traditional shadows. 

1.  **Base Layer:** Pure Black (#000000).
2.  **Surface Layer:** Semi-transparent glass (`rgba(255,255,255,0.03)`) with `backdrop-blur-3xl`.
3.  **Overlay Layer:** Higher opacity glass with a 1px border highlight using the primary cyan at 20% opacity.
4.  **Luminous Tier:** Active elements emit a `drop-shadow` glow using the Primary Cyan or Alert Red. The glow radius indicates the importance or intensity of the data point.

Standard drop shadows are discouraged; instead, use "inner glows" on borders to simulate the thickness of a glass panel illuminated from within.

## Shapes

The shape language is strictly **Tactical and Sharp**. Standard UI elements utilize 0px rounding to emphasize a military-grade, precision-engineered feel. 

Where "subtle rounding" is required for ergonomic touch targets on mobile, a maximum radius of **2px** may be applied. Avoid circles unless used for status indicators or avatars. Data containers should utilize 45-degree "clipped corners" for decorative accents in the corners of the screen to further the HUD aesthetic.

## Components

- **Buttons:** Ghost-style buttons with 1px Cyan borders. Hover states trigger a "Fill" animation with a Cyan glow and black text.
- **Status Indicators:** Small 8px squares. Critical status indicators must feature a "Pulse" animation (0.5s ease-in-out) to draw immediate ocular attention.
- **Data Cards:** Heavy glass blur, no background color other than the blur itself. Use 1px top-left and bottom-right corner accents in Cyan to "frame" the data.
- **Input Fields:** Monospaced text entry. The cursor should be a solid Cyan block. Underline-only styling is preferred over full boxes to maintain a clean HUD look.
- **Technical Logs:** Constant stream of JetBrains Mono text. Syntax highlighting should use the Primary Cyan for keys and white for values.
- **Progress Bars:** Segmented blocks rather than a continuous line, evoking vintage digital load sequences.
- **Alerts:** Full-width glass banners with a thick 4px left-border highlight in Alert Red, accompanied by a subtle red background tint (`rgba(255, 0, 60, 0.1)`).