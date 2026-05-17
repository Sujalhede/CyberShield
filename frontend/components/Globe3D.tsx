'use client';
import { useRef, useMemo } from 'react';
import { Canvas, useFrame } from '@react-three/fiber';
import { Points, PointMaterial } from '@react-three/drei';
import * as THREE from 'three';

function ParticleGlobe({ count = 4000, radius = 2.5 }) {
  const pointsRef = useRef<THREE.Points>(null);
  
  const positions = useMemo(() => {
    // Generate points on the surface of the sphere using spherical coordinates
    const pts = new Float32Array(count * 3);
    for (let i = 0; i < count; i++) {
      const u = Math.random();
      const v = Math.random();
      const theta = 2 * Math.PI * u;
      const phi = Math.acos(2 * v - 1);
      
      pts[i * 3] = radius * Math.sin(phi) * Math.cos(theta);     // x
      pts[i * 3 + 1] = radius * Math.sin(phi) * Math.sin(theta); // y
      pts[i * 3 + 2] = radius * Math.cos(phi);                   // z
    }
    return pts;
  }, [count, radius]);

  useFrame((state, delta) => {
    if (pointsRef.current) {
      // Auto-rotate the globe slowly
      pointsRef.current.rotation.y += delta * 0.05;
      pointsRef.current.rotation.x += delta * 0.02;
    }
  });

  return (
    <Points ref={pointsRef} positions={positions} stride={3} frustumCulled={false}>
      <PointMaterial
        transparent
        color="#00f2ff"
        size={0.02}
        sizeAttenuation={true}
        depthWrite={false}
        blending={THREE.AdditiveBlending}
      />
    </Points>
  );
}

export default function Globe3D() {
  return (
    <div style={{ width: '100%', height: '100%', position: 'absolute', inset: 0, zIndex: 0, pointerEvents: 'none' }}>
      <Canvas camera={{ position: [0, 0, 4.5] }}>
        <ParticleGlobe count={5000} radius={2.2} />
      </Canvas>
    </div>
  );
}
