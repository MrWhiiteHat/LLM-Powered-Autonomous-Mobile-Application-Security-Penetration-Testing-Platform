/**
 * MSA (Mobile Security Agent) — Interactive Realistic 3D WebGL Hero Scene
 * Powered by local Three.js (r147). Features:
 * - Rounded brushed-titanium 3D smartphone with live CanvasTexture HUD & sweeping scan laser
 * - Floating beveled titanium hex shield enclosing a glowing crimson crystal core
 * - Counter-rotating gyroscopic defense rings + depth particle field
 * - Drag-to-orbit 360deg with inertia, scroll-zoom, pointer specular tracking, and 3 interactive modes
 */
(function () {
  window.MSA3D = {
    mode: 'shield', // 'shield' | 'scan' | 'xray'
    setMode: null,
    pulseScan: null
  };

  function createRoundedRectShape(w, h, r) {
    const s = new THREE.Shape();
    const x = -w / 2;
    const y = -h / 2;
    s.moveTo(x + r, y);
    s.lineTo(x + w - r, y);
    s.quadraticCurveTo(x + w, y, x + w, y + r);
    s.lineTo(x + w, y + h - r);
    s.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
    s.lineTo(x + r, y + h);
    s.quadraticCurveTo(x, y + h, x, y + h - r);
    s.lineTo(x, y + r);
    s.quadraticCurveTo(x, y, x + r, y);
    return s;
  }

  function createHexRingShape(outerR, innerR) {
    const shape = new THREE.Shape();
    for (let i = 0; i < 6; i++) {
      const a = (i / 6) * Math.PI * 2 - Math.PI / 2;
      const px = Math.cos(a) * outerR;
      const py = Math.sin(a) * outerR;
      if (i === 0) shape.moveTo(px, py);
      else shape.lineTo(px, py);
    }
    shape.closePath();

    const hole = new THREE.Path();
    for (let i = 0; i < 6; i++) {
      const a = (i / 6) * Math.PI * 2 - Math.PI / 2;
      const px = Math.cos(a) * innerR;
      const py = Math.sin(a) * innerR;
      if (i === 0) hole.moveTo(px, py);
      else hole.lineTo(px, py);
    }
    hole.closePath();
    shape.holes.push(hole);
    return shape;
  }

  function createPhoneScreenTexture() {
    const c = document.createElement('canvas');
    c.width = 256;
    c.height = 512;
    const ctx = c.getContext('2d');

    function redraw(sweepNorm, mode) {
      ctx.fillStyle = '#07080B';
      ctx.fillRect(0, 0, 256, 512);

      // Subtle grid lines
      ctx.strokeStyle = 'rgba(255, 82, 71, 0.08)';
      ctx.lineWidth = 1;
      for (let gx = 0; gx < 256; gx += 24) {
        ctx.beginPath(); ctx.moveTo(gx, 0); ctx.lineTo(gx, 512); ctx.stroke();
      }
      for (let gy = 0; gy < 512; gy += 24) {
        ctx.beginPath(); ctx.moveTo(0, gy); ctx.lineTo(256, gy); ctx.stroke();
      }

      // Header bar on phone display
      ctx.fillStyle = '#14151A';
      ctx.fillRect(18, 28, 220, 40);
      ctx.fillStyle = '#FF5247';
      ctx.fillRect(28, 42, 12, 12);
      ctx.fillStyle = '#E2E8F0';
      ctx.font = 'bold 14px monospace';
      ctx.fillText('MSA ENGINE v2.0', 50, 53);

      // Simulated AST / APK audit bars
      const bars = [0.78, 0.56, 0.92, 0.64, 0.85, 0.44, 0.72, 0.88];
      bars.forEach((b, idx) => {
        const y = 96 + idx * 42;
        ctx.fillStyle = '#131419';
        ctx.fillRect(22, y, 212, 24);
        const pulse = Math.sin(sweepNorm * Math.PI * 2 + idx * 0.7) * 0.08;
        const w = Math.max(24, Math.min(204, (b + pulse) * 204));
        ctx.fillStyle = mode === 'scan'
          ? (idx % 2 === 0 ? 'rgba(74, 222, 128, 0.85)' : 'rgba(255, 82, 71, 0.85)')
          : (idx % 3 === 0 ? 'rgba(255, 82, 71, 0.82)' : 'rgba(180, 180, 188, 0.35)');
        ctx.fillRect(26, y + 6, w, 12);
      });

      // Sweeping horizontal laser beam
      const ly = 24 + sweepNorm * 464;
      const grad = ctx.createLinearGradient(0, ly - 32, 0, ly + 32);
      grad.addColorStop(0, 'rgba(255, 82, 71, 0)');
      grad.addColorStop(0.5, mode === 'scan' ? 'rgba(74, 222, 128, 0.55)' : 'rgba(255, 82, 71, 0.45)');
      grad.addColorStop(1, 'rgba(255, 82, 71, 0)');
      ctx.fillStyle = grad;
      ctx.fillRect(10, ly - 32, 236, 64);

      ctx.fillStyle = mode === 'scan' ? '#4ADE80' : '#FF5247';
      ctx.fillRect(14, ly, 228, 3);
    }

    redraw(0.2, 'shield');
    const tex = new THREE.CanvasTexture(c);
    tex.needsUpdate = true;
    return { tex, redraw };
  }

  function initMSA3D() {
    const canvas = document.getElementById('msa-3d-canvas');
    const stage = document.getElementById('msa-3d-stage');
    const fallback = document.getElementById('msa-3d-fallback');
    if (!canvas || !stage || typeof THREE === 'undefined') return;

    let renderer;
    try {
      renderer = new THREE.WebGLRenderer({
        canvas,
        antialias: true,
        alpha: true,
        powerPreference: 'high-performance'
      });
    } catch {
      return; // cleanly keep fallback PNG if WebGL unavailable
    }

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.outputEncoding = THREE.sRGBEncoding;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.25;

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(38, 1, 0.1, 100);
    camera.position.set(0, 0.15, 6.2);

    // Master assembly rotated smoothly + dragged by pointer
    const rootGroup = new THREE.Group();
    scene.add(rootGroup);

    // ─── Studio Lighting ───
    const ambient = new THREE.AmbientLight(0xffffff, 0.45);
    scene.add(ambient);

    const keyLight = new THREE.DirectionalLight(0xf1f5f9, 2.2);
    keyLight.position.set(4, 6, 5);
    scene.add(keyLight);

    const rimLight = new THREE.PointLight(0xff5247, 3.2, 16);
    rimLight.position.set(-3.5, 2.2, 3.5);
    scene.add(rimLight);

    const underLight = new THREE.PointLight(0xd9161d, 2.4, 14);
    underLight.position.set(1.5, -3.5, 2.5);
    scene.add(underLight);

    const emeraldAccent = new THREE.PointLight(0x4ade80, 0.0, 12);
    emeraldAccent.position.set(3.2, 1.5, 3.0);
    scene.add(emeraldAccent);

    // ─── Materials ───
    const titaniumMat = new THREE.MeshStandardMaterial({
      color: 0x22232b,
      metalness: 0.9,
      roughness: 0.24
    });

    const darkGlassMat = new THREE.MeshPhysicalMaterial({
      color: 0x0b0c10,
      metalness: 0.2,
      roughness: 0.08,
      clearcoat: 1.0,
      clearcoatRoughness: 0.06
    });

    const rubyCoreMat = new THREE.MeshPhysicalMaterial({
      color: 0xff2b22,
      emissive: 0xa80e16,
      emissiveIntensity: 0.95,
      metalness: 0.15,
      roughness: 0.12,
      clearcoat: 1.0,
      clearcoatRoughness: 0.05
    });

    const ringCrimsonMat = new THREE.MeshBasicMaterial({
      color: 0xff5247,
      transparent: true,
      opacity: 0.5
    });

    const ringMutedMat = new THREE.MeshBasicMaterial({
      color: 0x9e9ea6,
      transparent: true,
      opacity: 0.35
    });

    // ─── 1. Sleek 3D Smartphone Assembly ───
    const phoneGroup = new THREE.Group();
    phoneGroup.position.set(0.65, 0.0, -0.25);
    phoneGroup.rotation.set(0.08, -0.35, -0.05);
    rootGroup.add(phoneGroup);

    const bodyShape = createRoundedRectShape(1.56, 3.12, 0.22);
    const bodyGeo = new THREE.ExtrudeGeometry(bodyShape, {
      depth: 0.14,
      bevelEnabled: true,
      bevelThickness: 0.035,
      bevelSize: 0.03,
      bevelSegments: 4
    });
    bodyGeo.center();
    const phoneBody = new THREE.Mesh(bodyGeo, titaniumMat);
    phoneGroup.add(phoneBody);

    // Dynamic OLED Screen Mesh
    const screenData = createPhoneScreenTexture();
    const screenMat = new THREE.MeshStandardMaterial({
      map: screenData.tex,
      emissiveMap: screenData.tex,
      emissive: new THREE.Color(0xffffff),
      emissiveIntensity: 0.65,
      roughness: 0.12,
      metalness: 0.1
    });
    const screenPlane = new THREE.Mesh(new THREE.PlaneGeometry(1.4, 2.94), screenMat);
    screenPlane.position.z = 0.11;
    phoneGroup.add(screenPlane);

    // Back camera island detail (looks great when user orbits 180deg!)
    const camBump = new THREE.Mesh(
      new THREE.ExtrudeGeometry(createRoundedRectShape(0.55, 0.55, 0.1), {
        depth: 0.04, bevelEnabled: true, bevelThickness: 0.015, bevelSize: 0.015, bevelSegments: 2
      }),
      darkGlassMat
    );
    camBump.position.set(-0.34, 0.95, -0.13);
    phoneGroup.add(camBump);

    // ─── 2. Orbiting Hexagonal Titanium Armor Shield + Ruby Core ───
    const shieldGroup = new THREE.Group();
    shieldGroup.position.set(-0.78, -0.06, 0.55);
    shieldGroup.rotation.set(0.12, 0.35, 0.08);
    rootGroup.add(shieldGroup);

    const outerHex = new THREE.Mesh(
      new THREE.ExtrudeGeometry(createHexRingShape(0.95, 0.52), {
        depth: 0.16,
        bevelEnabled: true,
        bevelThickness: 0.05,
        bevelSize: 0.04,
        bevelSegments: 3
      }),
      titaniumMat
    );
    outerHex.geometry.center();
    shieldGroup.add(outerHex);

    const innerRim = new THREE.Mesh(
      new THREE.ExtrudeGeometry(createHexRingShape(0.50, 0.41), {
        depth: 0.20, bevelEnabled: true, bevelThickness: 0.02, bevelSize: 0.02, bevelSegments: 2
      }),
      new THREE.MeshStandardMaterial({ color: 0xff5247, metalness: 0.85, roughness: 0.2 })
    );
    innerRim.geometry.center();
    shieldGroup.add(innerRim);

    const rubyCore = new THREE.Mesh(new THREE.OctahedronGeometry(0.36, 1), rubyCoreMat);
    shieldGroup.add(rubyCore);

    const coreWire = new THREE.Mesh(
      new THREE.IcosahedronGeometry(0.42, 0),
      new THREE.MeshBasicMaterial({ color: 0xff7066, wireframe: true, transparent: true, opacity: 0.32 })
    );
    shieldGroup.add(coreWire);

    // ─── 3. Gyroscopic Orbital Defense Rings & Nodes ───
    const ring1 = new THREE.Mesh(new THREE.TorusGeometry(2.15, 0.014, 8, 96), ringCrimsonMat);
    ring1.rotation.set(Math.PI * 0.38, Math.PI * 0.12, 0);
    rootGroup.add(ring1);

    const ring2 = new THREE.Mesh(new THREE.TorusGeometry(2.45, 0.010, 8, 96), ringMutedMat);
    ring2.rotation.set(-Math.PI * 0.32, Math.PI * 0.25, 0.4);
    rootGroup.add(ring2);

    // Orbiting telemetry node spheres
    const satA = new THREE.Mesh(new THREE.SphereGeometry(0.065, 16, 16), new THREE.MeshBasicMaterial({ color: 0xff5247 }));
    const satB = new THREE.Mesh(new THREE.SphereGeometry(0.055, 16, 16), new THREE.MeshBasicMaterial({ color: 0x4ade80 }));
    ring1.add(satA);
    ring2.add(satB);

    // ─── 4. Subtle Depth Security Particles ───
    const pCount = 70;
    const pPos = new Float32Array(pCount * 3);
    for (let i = 0; i < pCount; i++) {
      pPos[i * 3] = (Math.random() - 0.5) * 7.2;
      pPos[i * 3 + 1] = (Math.random() - 0.5) * 5.2;
      pPos[i * 3 + 2] = (Math.random() - 0.5) * 4.0 - 0.5;
    }
    const pGeo = new THREE.BufferGeometry();
    pGeo.setAttribute('position', new THREE.BufferAttribute(pPos, 3));
    const particles = new THREE.Points(
      pGeo,
      new THREE.PointsMaterial({ color: 0xff7066, size: 0.035, transparent: true, opacity: 0.55 })
    );
    scene.add(particles);

    // Hide static fallback cleanly now that live WebGL canvas is ready
    if (fallback) fallback.style.display = 'none';
    canvas.style.opacity = '1';

    // ─── Interactive Pointer Orbit + Zoom + Mode Switch ───
    let targetRotX = 0.05;
    let targetRotY = -0.1;
    let velX = 0;
    let velY = 0;
    let isDragging = false;
    let lastX = 0;
    let lastY = 0;
    let hoverNX = 0;
    let hoverNY = 0;
    let targetZoom = 6.2;
    let scanPulseBoost = 0;

    function updateSize() {
      const rect = stage.getBoundingClientRect();
      const w = Math.max(220, Math.round(rect.width));
      const h = Math.max(220, Math.round(rect.height));
      renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
    }
    updateSize();
    window.addEventListener('resize', updateSize);

    canvas.addEventListener('pointerdown', (e) => {
      isDragging = true;
      lastX = e.clientX;
      lastY = e.clientY;
      canvas.setPointerCapture?.(e.pointerId);
    });

    window.addEventListener('pointermove', (e) => {
      const rect = stage.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        hoverNX = Math.max(-1, Math.min(1, ((e.clientX - rect.left) / rect.width - 0.5) * 2));
        hoverNY = Math.max(-1, Math.min(1, ((e.clientY - rect.top) / rect.height - 0.5) * 2));
      }
      if (!isDragging) return;
      const dx = e.clientX - lastX;
      const dy = e.clientY - lastY;
      lastX = e.clientX;
      lastY = e.clientY;
      velY = dx * 0.0085;
      velX = dy * 0.0085;
      targetRotY += velY;
      targetRotX = Math.max(-0.95, Math.min(0.95, targetRotX + velX));
    });

    window.addEventListener('pointerup', () => {
      isDragging = false;
    });

    stage.addEventListener('wheel', (e) => {
      e.preventDefault();
      targetZoom = Math.max(4.4, Math.min(8.0, targetZoom + e.deltaY * 0.0025));
    }, { passive: false });

    function applyMode(mode) {
      window.MSA3D.mode = mode;
      const isXray = mode === 'xray';
      const isScan = mode === 'scan';
      titaniumMat.wireframe = isXray;
      darkGlassMat.wireframe = isXray;
      outerHex.material.wireframe = isXray;
      rubyCore.material.wireframe = isXray;
      emeraldAccent.intensity = isScan ? 2.4 : 0.0;
      rubyCoreMat.emissive.setHex(isScan ? 0x10b981 : 0xa80e16);
      ringCrimsonMat.color.setHex(isScan ? 0x4ade80 : 0xff5247);

      document.querySelectorAll('.msa-mode-btn').forEach(btn => {
        const active = btn.dataset.mode === mode;
        btn.classList.toggle('bg-primary-container', active);
        btn.classList.toggle('border-primary/50', active);
        btn.classList.toggle('text-on-primary-container', active);
        btn.classList.toggle('bg-surface-elevated', !active);
        btn.classList.toggle('border-border', !active);
        btn.classList.toggle('text-on-surface-muted', !active);
      });
    }

    window.MSA3D.setMode = applyMode;
    window.MSA3D.pulseScan = () => {
      scanPulseBoost = 1.0;
      applyMode('scan');
    };

    document.querySelectorAll('.msa-mode-btn').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        applyMode(btn.dataset.mode || 'shield');
      });
    });

    // Render loop
    let lastTime = performance.now();
    let frameCount = 0;

    function animate(now) {
      requestAnimationFrame(animate);
      const dt = Math.min(0.05, (now - lastTime) / 1000);
      lastTime = now;
      const t = now * 0.001;
      frameCount++;

      const speedMult = window.MSA3D.mode === 'scan' ? 2.2 : 1.0;
      scanPulseBoost = Math.max(0, scanPulseBoost - dt * 0.45);
      const spinMult = speedMult + scanPulseBoost * 2.5;

      // Inertial spin
      if (!isDragging) {
        targetRotY += (velY + 0.18 * dt * spinMult);
        targetRotX += velX;
        velX *= 0.92;
        velY *= 0.92;
      }

      // Smooth interpolation on master group + pointer parallax tilt
      rootGroup.rotation.y += (targetRotY + hoverNX * 0.18 - rootGroup.rotation.y) * 0.1;
      rootGroup.rotation.x += (targetRotX + hoverNY * 0.12 - rootGroup.rotation.x) * 0.1;
      camera.position.z += (targetZoom - camera.position.z) * 0.1;

      // Floating vertical bobbing
      phoneGroup.position.y = Math.sin(t * 1.4) * 0.09;
      shieldGroup.position.y = -0.06 + Math.cos(t * 1.8) * 0.11;
      shieldGroup.rotation.y = 0.35 + Math.sin(t * 0.9) * 0.25;
      rubyCore.rotation.y += dt * 1.1 * spinMult;
      rubyCore.rotation.x += dt * 0.55 * spinMult;
      coreWire.rotation.y -= dt * 0.8 * spinMult;

      // Orbital ring & node motion
      ring1.rotation.z += dt * 0.35 * spinMult;
      ring2.rotation.z -= dt * 0.28 * spinMult;
      satA.position.set(Math.cos(t * 1.6 * spinMult) * 2.15, Math.sin(t * 1.6 * spinMult) * 2.15, 0);
      satB.position.set(Math.cos(-t * 1.2 * spinMult) * 2.45, Math.sin(-t * 1.2 * spinMult) * 2.45, 0);

      particles.rotation.y += dt * 0.06;

      // Pointer specular light tracking
      rimLight.position.x = -2.5 + hoverNX * 3.0;
      rimLight.position.y = 1.8 - hoverNY * 2.5;

      // Live phone screen scan laser sweep (every 2 frames to stay ultra fast)
      if (frameCount % 2 === 0) {
        const sweep = ((t * (window.MSA3D.mode === 'scan' ? 0.65 : 0.28)) % 1);
        screenData.redraw(sweep, window.MSA3D.mode);
        screenData.tex.needsUpdate = true;
      }

      renderer.render(scene, camera);
    }

    requestAnimationFrame(animate);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initMSA3D);
  } else {
    initMSA3D();
  }
})();
