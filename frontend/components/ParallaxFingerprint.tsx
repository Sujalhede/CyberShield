'use client';
import { useRef, useMemo } from 'react';
import { Canvas, useFrame, useThree } from '@react-three/fiber';
import { Points, PointMaterial } from '@react-three/drei';
import * as THREE from 'three';

function FingerprintParticles() {
  const pointsRef = useRef<THREE.Points>(null);
  const { mouse } = useThree();
  
  // Generate a swirling concentric pattern to mimic a fingerprint/data stream
  const positions = useMemo(() => {
    const count = 3000;
    const pts = new Float32Array(count * 3);
    for (let i = 0; i < count; i++) {
      const radius = Math.random() * 3;
      const angle = Math.random() * Math.PI * 2;
      // Add some spiral noise to make it look like fingerprint ridges
      const spiral = radius * 5;
      
      pts[i * 3] = Math.cos(angle + spiral) * radius;     // x
      pts[i * 3 + 1] = Math.sin(angle + spiral) * radius; // y
      pts[i * 3 + 2] = (Math.random() - 0.5) * 0.2;       // z (slight depth)
    }
    return pts;
  }, []);

  useFrame((state, delta) => {
    if (pointsRef.current) {
      // Deep Parallax effect based on mouse hover position
      const targetX = (mouse.x * Math.PI) / 8;
      const targetY = (mouse.y * Math.PI) / 8;
      
      pointsRef.current.rotation.y += (targetX - pointsRef.current.rotation.y) * 0.1;
      pointsRef.current.rotation.x += (-targetY - pointsRef.current.rotation.x) * 0.1;
      
      // Gentle breathing animation
      pointsRef.current.position.z = Math.sin(state.clock.elapsedTime * 2) * 0.05;
    }
  });

  return (
    <Points ref={pointsRef} positions={positions} stride={3} frustumCulled={false}>
      <PointMaterial
        transparent
        color="#00f2ff"
        size={0.03}
        sizeAttenuation={true}
        depthWrite={false}
        blending={THREE.AdditiveBlending}
      />
    </Points>
  );
}

export default function ParallaxFingerprint() {
  return (
    <div style={{ width: '100%', height: '100%', position: 'absolute', inset: 0, zIndex: 0 }}>
      <Canvas camera={{ position: [0, 0, 5] }}>
        <ambientLight intensity={0.5} />
        <FingerprintParticles />
      </Canvas>
    </div>
  );
}
