/**
 * MSA (Mobile Security Agent) — Live 3D Security Inspection Portals (10 Phases)
 * Powered by Three.js (r147). Features:
 * - High-detail brushed-titanium 3D Smartphone on the left with a live CanvasTexture OLED HUD
 *   reflecting active APK name, phase progress %, and sweeping scan laser during app scanning
 * - 10 sleek dark-gunmetal beveled inspection arch portals (01..10) threaded by an optical fiber rail
 * - No cluttered 3D boxes or floating low-poly toys; active/running phase ignites with spinning
 *   crimson collimator rings, volumetric vertical beacon, and high-speed particle/packet streams
 * - Clean docked bottom-right glass HUD card so no 3D portal is ever covered
 */
(function () {
  const STAGES = [
    { num: 1, tag: '01', name: 'App Info', sub: 'SHA-256 & Signing Certs' },
    { num: 2, tag: '02', name: 'Manifest & AST', sub: '32 Perms & Exported IPC' },
    { num: 3, tag: '03', name: 'JADX & Smali', sub: 'Decompilation & Secrets' },
    { num: 4, tag: '04', name: 'Storage & Crypto', sub: 'SQLite & Cipher Audits' },
    { num: 5, tag: '05', name: 'Network & TLS', sub: 'TrustManager & Pinning' },
    { num: 6, tag: '06', name: 'API Security', sub: 'OWASP API Top 10' },
    { num: 7, tag: '07', name: 'Frida Runtime', sub: 'Hooks & Zero-Day Probes' },
    { num: 8, tag: '08', name: 'Hybrid RAG', sub: 'BM25 + TF-IDF (k=60)' },
    { num: 9, tag: '09', name: 'LLM & CVSS', sub: 'Qwen FP Pruning & Score' },
    { num: 10, tag: '10', name: 'Report Export', sub: 'HTML5 & JSON Dossier' }
  ];

  const COLORS = {
    titanium: 0x1e2028,
    padDark: 0x111218,
    slate: 0x3f424e,
    crimson: 0xff5247,
    coral: 0xff7066,
    emerald: 0x4ade80,
    amber: 0xe5a93b
  };

  const state = {
    initialized: false,
    scene: null,
    camera: null,
    renderer: null,
    stageEl: null,
    portals: [], // 10 inspection gates { num, st, group, archMat, rimMat, padMat, beaconMat, badgeMat, basePos }
    phoneGroup: null,
    phoneHud: null,
    reportGroup: null,
    reportRingMat: null,
    scanCollimator: null,
    curveMain: null,
    railMat: null,
    packets: [],
    pulseWaves: [],
    selectedNum: 2,
    hoveredNum: -1,
    activeStep: 1,
    progressPct: 0,
    scanStatus: 'idle', // 'idle' | 'running' | 'completed'
    stepLabel: 'Standby',
    filename: 'No App Selected',
    viewMode: 'overview',
    stageLocked: true,
    orbit: {
      yaw: -0.02,
      pitch: 0.22,
      distance: 13.4,
      targetYaw: -0.02,
      targetPitch: 0.22,
      targetDistance: 13.4,
      focus: new THREE.Vector3(0.15, 0.0, 0),
      targetFocus: new THREE.Vector3(0.15, 0.0, 0),
      dragging: false,
      dragMoved: false,
      lastX: 0,
      lastY: 0
    },
    clock: new THREE.Clock()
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

  function makeBadgeTexture(numStr, fg, stroke) {
    const c = document.createElement('canvas');
    c.width = 96;
    c.height = 96;
    const ctx = c.getContext('2d');
    ctx.beginPath();
    ctx.arc(48, 48, 38, 0, Math.PI * 2);
    ctx.fillStyle = '#0B0B0E';
    ctx.fill();
    ctx.lineWidth = 5;
    ctx.strokeStyle = stroke;
    ctx.stroke();

    ctx.fillStyle = fg;
    ctx.font = 'bold 34px "JetBrains Mono", monospace';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(numStr, 48, 50);
    const tex = new THREE.CanvasTexture(c);
    tex.needsUpdate = true;
    return tex;
  }

  function createLivePhoneHud() {
    const c = document.createElement('canvas');
    c.width = 256;
    c.height = 512;
    const ctx = c.getContext('2d');
    const tex = new THREE.CanvasTexture(c);

    function draw(sweep, pct, stepNum, status, stepLabel, filename) {
      ctx.fillStyle = '#07080B';
      ctx.fillRect(0, 0, 256, 512);

      // Grid lines
      ctx.strokeStyle = status === 'running' ? 'rgba(255, 82, 71, 0.14)' : 'rgba(255, 255, 255, 0.05)';
      ctx.lineWidth = 1;
      for (let gx = 0; gx < 256; gx += 32) {
        ctx.beginPath(); ctx.moveTo(gx, 0); ctx.lineTo(gx, 512); ctx.stroke();
      }
      for (let gy = 0; gy < 512; gy += 32) {
        ctx.beginPath(); ctx.moveTo(0, gy); ctx.lineTo(256, gy); ctx.stroke();
      }

      // Header bar
      ctx.fillStyle = '#14151C';
      ctx.fillRect(16, 26, 224, 54);
      ctx.fillStyle = status === 'running' ? '#FF5247' : status === 'completed' ? '#4ADE80' : '#71717A';
      ctx.fillRect(16, 26, 5, 54);

      ctx.fillStyle = '#FFFFFF';
      ctx.font = 'bold 15px monospace';
      ctx.fillText(status === 'running' ? 'SCANNING LIVE' : status === 'completed' ? 'AUDIT COMPLETE' : 'MSA READY', 32, 49);
      ctx.fillStyle = '#B4B4BC';
      ctx.font = '12px monospace';
      const shortName = String(filename || 'target.apk').slice(0, 22);
      ctx.fillText(shortName, 32, 68);

      // Progress gauge strip
      ctx.fillStyle = '#181920';
      ctx.fillRect(18, 98, 220, 20);
      const fillW = Math.max(8, Math.round((Math.min(100, pct || 0) / 100) * 212));
      ctx.fillStyle = status === 'completed' ? '#4ADE80' : '#FF5247';
      ctx.fillRect(22, 102, fillW, 12);

      ctx.fillStyle = '#FFFFFF';
      ctx.font = 'bold 16px monospace';
      ctx.fillText(`PHASE ${String(stepNum || 1).padStart(2, '0')}/10 · ${pct || 0}%`, 18, 146);

      ctx.fillStyle = '#FF8A80';
      ctx.font = '12px monospace';
      ctx.fillText(String(stepLabel || 'Engine Standby').slice(0, 25), 18, 168);

      // 10 mini live phase rows inside phone screen
      for (let i = 1; i <= 10; i++) {
        const y = 188 + (i - 1) * 29;
        const rowDone = pct >= 100 || (status !== 'idle' && i < stepNum);
        const rowActive = status === 'running' && i === stepNum;
        ctx.fillStyle = rowActive ? 'rgba(255, 82, 71, 0.25)' : '#111218';
        ctx.fillRect(18, y, 220, 22);
        ctx.fillStyle = rowActive ? '#FF5247' : rowDone ? '#4ADE80' : '#52525B';
        ctx.fillRect(18, y, 5, 22);
        ctx.fillStyle = rowActive || rowDone ? '#FFFFFF' : '#71717A';
        ctx.font = '12px monospace';
        ctx.fillText(`${String(i).padStart(2, '0')}  ${STAGES[i - 1].name}`, 32, y + 15);
      }

      // Live volumetric sweep laser during active scans
      if (status === 'running' || status === 'completed') {
        const ly = 26 + sweep * 456;
        const grad = ctx.createLinearGradient(0, ly - 24, 0, ly + 24);
        const rgba = status === 'running' ? '255, 82, 71' : '74, 222, 128';
        grad.addColorStop(0, `rgba(${rgba}, 0)`);
        grad.addColorStop(0.5, `rgba(${rgba}, 0.55)`);
        grad.addColorStop(1, `rgba(${rgba}, 0)`);
        ctx.fillStyle = grad;
        ctx.fillRect(12, ly - 24, 232, 48);
        ctx.fillStyle = status === 'running' ? '#FF5247' : '#4ADE80';
        ctx.fillRect(16, ly, 224, 2.5);
      }

      tex.needsUpdate = true;
    }

    draw(0.2, 0, 1, 'idle', 'Standby', 'target.apk');
    return { tex, draw };
  }

  function computePortalPos(idx) {
    // Sweeping clean arc from front-left (near phone) to right (report)
    const u = idx / 9; // 0..1
    const x = -4.9 + u * 11.4;
    const z = Math.sin(u * Math.PI * 1.15 - 0.35) * 1.65;
    const y = -0.35 + Math.sin(u * Math.PI) * 0.28;
    return new THREE.Vector3(x, y, z);
  }

  function buildScene(canvas, stage) {
    const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true, powerPreference: 'high-performance' });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(stage.clientWidth || 1100, stage.clientHeight || 460, false);
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.12;

    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x080809, 0.025);

    const camera = new THREE.PerspectiveCamera(36, (stage.clientWidth || 1100) / (stage.clientHeight || 460), 0.1, 120);

    // Architectural Dark Lighting
    scene.add(new THREE.AmbientLight(0xffffff, 0.55));
    const keyLight = new THREE.DirectionalLight(0xffffff, 1.55);
    keyLight.position.set(5, 11, 9);
    scene.add(keyLight);

    const leftCrimson = new THREE.PointLight(COLORS.crimson, 2.2, 20);
    leftCrimson.position.set(-6.5, 2.5, 3);
    scene.add(leftCrimson);

    const rightCool = new THREE.PointLight(0x3b82f6, 1.1, 22);
    rightCool.position.set(7, 3.5, -4);
    scene.add(rightCool);

    // Subtle Obsidian Floor Grid
    const grid = new THREE.GridHelper(30, 30, 0x2a2b34, 0x14151a);
    grid.position.y = -1.55;
    scene.add(grid);

    // 1. REALISTIC 3D TITANIUM SMARTPHONE SCANNER (Left Anchor)
    const phoneGroup = new THREE.Group();
    phoneGroup.position.set(-7.6, 0.15, 0.2);
    phoneGroup.rotation.y = 0.48;

    const chassisGeo = new THREE.ExtrudeGeometry(createRoundedRectShape(1.5, 2.95, 0.2), {
      depth: 0.15, bevelEnabled: true, bevelThickness: 0.025, bevelSize: 0.025, bevelSegments: 4
    });
    chassisGeo.center();
    const chassis = new THREE.Mesh(
      chassisGeo,
      new THREE.MeshStandardMaterial({ color: 0x262832, metalness: 0.85, roughness: 0.25 })
    );
    phoneGroup.add(chassis);

    const phoneHud = createLivePhoneHud();
    const screenMesh = new THREE.Mesh(
      new THREE.PlaneGeometry(1.32, 2.74),
      new THREE.MeshBasicMaterial({ map: phoneHud.tex })
    );
    screenMesh.position.z = 0.105;
    phoneGroup.add(screenMesh);
    scene.add(phoneGroup);

    // 2. SEALED SECURITY DOSSIER SHIELD (Right Anchor)
    const reportGroup = new THREE.Group();
    reportGroup.position.set(8.2, 0.05, 0.15);
    reportGroup.rotation.y = -0.4;
    const plaqueGeo = new THREE.ExtrudeGeometry(createRoundedRectShape(1.5, 2.05, 0.18), {
      depth: 0.1, bevelEnabled: true, bevelThickness: 0.02, bevelSize: 0.02, bevelSegments: 3
    });
    plaqueGeo.center();
    const plaque = new THREE.Mesh(
      plaqueGeo,
      new THREE.MeshStandardMaterial({ color: 0x161820, metalness: 0.78, roughness: 0.28 })
    );
    const reportRingMat = new THREE.MeshStandardMaterial({
      color: COLORS.slate,
      emissive: COLORS.slate,
      emissiveIntensity: 0.45,
      metalness: 0.5,
      roughness: 0.25
    });
    const reportRing = new THREE.Mesh(new THREE.TorusGeometry(0.46, 0.038, 12, 48), reportRingMat);
    reportRing.position.z = 0.085;
    const reportCore = new THREE.Mesh(new THREE.OctahedronGeometry(0.24, 0), reportRingMat);
    reportCore.position.z = 0.1;
    reportGroup.add(plaque, reportRing, reportCore);
    scene.add(reportGroup);

    // 3. TEN MACHINED TITANIUM INSPECTION PORTALS (01..10)
    const portals = [];
    const pathPts = [new THREE.Vector3(-6.7, -0.35, 0.15)];

    STAGES.forEach((st, idx) => {
      const pos = computePortalPos(idx);
      pathPts.push(pos.clone());

      const group = new THREE.Group();
      group.position.copy(pos);
      group.userData = { nodeNum: st.num };

      // Dark titanium deck pad
      const padMat = new THREE.MeshStandardMaterial({
        color: COLORS.padDark,
        emissive: 0x08080a,
        metalness: 0.85,
        roughness: 0.3
      });
      const pad = new THREE.Mesh(new THREE.CylinderGeometry(0.54, 0.62, 0.14, 6), padMat);
      pad.position.y = -0.56;
      pad.userData = { nodeNum: st.num };
      group.add(pad);

      // Machined Vertical Inspection Portal Arch (uniform open perspective across all 10 gates)
      const archMat = new THREE.MeshStandardMaterial({
        color: COLORS.titanium,
        emissive: 0x101116,
        metalness: 0.82,
        roughness: 0.26
      });
      const arch = new THREE.Mesh(new THREE.TorusGeometry(0.54, 0.055, 10, 6), archMat);
      arch.rotation.y = Math.PI / 2 - 0.52;
      arch.userData = { nodeNum: st.num };
      group.add(arch);

      // Inner LED Status Filament Ring
      const rimMat = new THREE.MeshStandardMaterial({
        color: COLORS.slate,
        emissive: COLORS.slate,
        emissiveIntensity: 0.45,
        metalness: 0.3,
        roughness: 0.2
      });
      const rim = new THREE.Mesh(new THREE.TorusGeometry(0.45, 0.022, 10, 24), rimMat);
      rim.rotation.y = arch.rotation.y;
      rim.userData = { nodeNum: st.num };
      group.add(rim);

      // Vertical Volumetric Beacon (visible only when active/selected)
      const beaconMat = new THREE.MeshBasicMaterial({
        color: COLORS.crimson,
        transparent: true,
        opacity: 0.0,
        side: THREE.DoubleSide
      });
      const beacon = new THREE.Mesh(new THREE.CylinderGeometry(0.38, 0.52, 2.2, 18, 1, true), beaconMat);
      beacon.position.y = 0.52;
      group.add(beacon);

      // Crisp Numbered Medallion ("01" .. "10") cleanly above portal
      const badgeMat = new THREE.SpriteMaterial({
        map: makeBadgeTexture(st.tag, '#9E9EA6', '#3F424E'),
        transparent: true
      });
      const badge = new THREE.Sprite(badgeMat);
      badge.position.set(0, 0.98, 0);
      badge.scale.set(0.66, 0.66, 1);
      badge.userData = { nodeNum: st.num };
      group.add(badge);

      scene.add(group);
      portals.push({
        num: st.num,
        st,
        group,
        pad,
        arch,
        rim,
        beacon,
        badge,
        padMat,
        archMat,
        rimMat,
        beaconMat,
        badgeMat,
        basePos: pos.clone()
      });
    });

    pathPts.push(new THREE.Vector3(7.45, -0.2, 0.15));

    // 4. OPTICAL FIBER CONDUIT & DATA PACKETS
    const curveMain = new THREE.CatmullRomCurve3(pathPts);
    const railMat = new THREE.MeshBasicMaterial({ color: COLORS.crimson, transparent: true, opacity: 0.48 });
    scene.add(new THREE.Mesh(new THREE.TubeGeometry(curveMain, 140, 0.038, 8, false), railMat));

    const packets = [];
    const pktGeo = new THREE.SphereGeometry(0.095, 12, 12);
    for (let i = 0; i < 16; i++) {
      const mat = new THREE.MeshBasicMaterial({
        color: i % 4 === 0 ? COLORS.emerald : COLORS.crimson,
        transparent: true,
        opacity: 0.92
      });
      const mesh = new THREE.Mesh(pktGeo, mat);
      scene.add(mesh);
      packets.push({ mesh, mat, t: i / 16, speed: 0.09 + (i % 3) * 0.015 });
    }

    // 5. DUAL SPINNING SCAN COLLIMATOR (tracks currently selected / live scanning portal)
    const scanCollimator = new THREE.Group();
    const outerCol = new THREE.Mesh(
      new THREE.TorusGeometry(0.76, 0.025, 10, 36),
      new THREE.MeshBasicMaterial({ color: COLORS.crimson, transparent: true, opacity: 0.85 })
    );
    outerCol.rotation.x = Math.PI / 2;
    outerCol.position.y = -0.5;
    scanCollimator.add(outerCol);
    scanCollimator.position.copy(portals[1].basePos);
    scene.add(scanCollimator);

    state.scene = scene;
    state.camera = camera;
    state.renderer = renderer;
    state.stageEl = stage;
    state.portals = portals;
    state.phoneGroup = phoneGroup;
    state.phoneHud = phoneHud;
    state.reportGroup = reportGroup;
    state.reportRingMat = reportRingMat;
    state.scanCollimator = scanCollimator;
    state.curveMain = curveMain;
    state.railMat = railMat;
    state.packets = packets;
    state.initialized = true;
  }

  function applyStageVisuals() {
    if (!state.initialized) return;

    state.portals.forEach(p => {
      const isSelected = p.num === state.selectedNum;
      const isRunning = state.scanStatus === 'running' && p.num === state.activeStep;
      const isDone = state.progressPct >= 100 || (state.scanStatus !== 'idle' && p.num < state.activeStep);

      if (isRunning) {
        p.archMat.emissive.setHex(0x4e0b10);
        p.rimMat.color.setHex(COLORS.crimson);
        p.rimMat.emissive.setHex(COLORS.crimson);
        p.rimMat.emissiveIntensity = 1.8;
        p.padMat.emissive.setHex(0x3a0b10);
        p.beaconMat.color.setHex(COLORS.crimson);
        p.beaconMat.opacity = 0.22;
        p.badgeMat.map = makeBadgeTexture(p.st.tag, '#FFFFFF', '#FF5247');
      } else if (isSelected) {
        p.archMat.emissive.setHex(0x330d12);
        p.rimMat.color.setHex(COLORS.coral);
        p.rimMat.emissive.setHex(COLORS.crimson);
        p.rimMat.emissiveIntensity = 1.35;
        p.padMat.emissive.setHex(0x280c10);
        p.beaconMat.color.setHex(COLORS.coral);
        p.beaconMat.opacity = 0.14;
        p.badgeMat.map = makeBadgeTexture(p.st.tag, '#FFFFFF', '#FF7066');
      } else if (isDone) {
        p.archMat.emissive.setHex(0x0b1f14);
        p.rimMat.color.setHex(COLORS.emerald);
        p.rimMat.emissive.setHex(COLORS.emerald);
        p.rimMat.emissiveIntensity = 0.72;
        p.padMat.emissive.setHex(0x091910);
        p.beaconMat.opacity = 0.0;
        p.badgeMat.map = makeBadgeTexture(p.st.tag, '#4ADE80', '#227A43');
      } else {
        p.archMat.emissive.setHex(0x101116);
        p.rimMat.color.setHex(COLORS.slate);
        p.rimMat.emissive.setHex(0x1e2028);
        p.rimMat.emissiveIntensity = 0.35;
        p.padMat.emissive.setHex(0x08080a);
        p.beaconMat.opacity = 0.0;
        p.badgeMat.map = makeBadgeTexture(p.st.tag, '#9E9EA6', '#3F424E');
      }
      p.badgeMat.needsUpdate = true;
    });

    if (state.reportRingMat) {
      const finished = state.progressPct >= 100;
      state.reportRingMat.color.setHex(finished ? COLORS.emerald : COLORS.slate);
      state.reportRingMat.emissive.setHex(finished ? COLORS.emerald : 0x1e2028);
      state.reportRingMat.emissiveIntensity = finished ? 1.1 : 0.35;
    }

    updateDockedHud();
  }

  function updateDockedHud() {
    const hud = document.getElementById('pipeline-3d-active-callout');
    if (!hud) return;
    const focusNum = state.hoveredNum > 0 ? state.hoveredNum : state.selectedNum;
    const portal = state.portals.find(p => p.num === focusNum);
    if (!portal) return;

    const st = portal.st;
    const isRunning = state.scanStatus === 'running' && st.num === state.activeStep;
    const isDone = state.progressPct >= 100 || (state.scanStatus !== 'idle' && st.num < state.activeStep);
    const statusText = isRunning ? 'SCANNING NOW' : isDone ? 'VERIFIED' : 'STANDBY';
    const statusCls = isRunning ? 'text-primary' : isDone ? 'text-low' : 'text-on-surface-muted';

    hud.innerHTML = `
      <div class="flex items-center justify-between gap-3">
        <span class="font-mono text-mono-sm font-bold text-primary">PHASE ${st.tag}</span>
        <span class="font-mono text-mono-sm font-semibold ${statusCls}">${statusText}</span>
      </div>
      <div class="font-title text-title-md text-on-surface leading-tight mt-0.5">${st.name}</div>
      <div class="font-mono text-mono-sm text-on-surface-muted mt-0.5">${st.sub}</div>`;
    hud.classList.remove('hidden');
  }

  function spawnPulseWave(pos, colorHex) {
    if (!state.scene) return;
    const mesh = new THREE.Mesh(
      new THREE.RingGeometry(0.62, 0.78, 32),
      new THREE.MeshBasicMaterial({ color: colorHex || COLORS.crimson, transparent: true, opacity: 0.92, side: THREE.DoubleSide })
    );
    mesh.position.set(pos.x, pos.y - 0.5, pos.z);
    mesh.rotation.x = -Math.PI / 2;
    state.scene.add(mesh);
    state.pulseWaves.push({ mesh, age: 0 });
  }

  function attachControls(canvas, stage) {
    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();

    function getPointer(ev) {
      const rect = canvas.getBoundingClientRect();
      pointer.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
    }

    canvas.addEventListener('pointerdown', ev => {
      if (state.stageLocked) return;
      state.orbit.dragging = true;
      state.orbit.dragMoved = false;
      state.orbit.lastX = ev.clientX;
      state.orbit.lastY = ev.clientY;
    });

    window.addEventListener('pointerup', () => { state.orbit.dragging = false; });

    canvas.addEventListener('pointermove', ev => {
      if (state.orbit.dragging && !state.stageLocked) {
        const dx = ev.clientX - state.orbit.lastX;
        const dy = ev.clientY - state.orbit.lastY;
        if (Math.abs(dx) + Math.abs(dy) > 3) state.orbit.dragMoved = true;
        state.orbit.lastX = ev.clientX;
        state.orbit.lastY = ev.clientY;
        state.orbit.targetYaw -= dx * 0.0065;
        state.orbit.targetPitch = Math.max(0.05, Math.min(1.18, state.orbit.targetPitch + dy * 0.005));
        return;
      }
      if (!state.initialized) return;
      getPointer(ev);
      raycaster.setFromCamera(pointer, state.camera);
      const targets = state.portals.flatMap(p => [p.pad, p.arch, p.rim, p.badge]);
      const hits = raycaster.intersectObjects(targets, false);
      const hitNum = hits.length ? hits[0].object.userData.nodeNum : -1;
      if (hitNum !== state.hoveredNum) {
        state.hoveredNum = hitNum;
        updateDockedHud();
      }
      canvas.style.cursor = hitNum > 0 ? 'pointer' : (state.stageLocked ? 'default' : 'grab');
    });

    canvas.addEventListener('mouseleave', () => {
      if (state.hoveredNum !== -1) {
        state.hoveredNum = -1;
        updateDockedHud();
      }
    });

    canvas.addEventListener('click', ev => {
      if (state.orbit.dragMoved || !state.initialized) return;
      getPointer(ev);
      raycaster.setFromCamera(pointer, state.camera);
      const targets = state.portals.flatMap(p => [p.pad, p.arch, p.rim, p.badge]);
      const hits = raycaster.intersectObjects(targets, false);
      if (hits.length && typeof window.selectPipelinePhase === 'function') {
        window.selectPipelinePhase(hits[0].object.userData.nodeNum, { flyCamera: true });
      }
    });

    canvas.addEventListener('wheel', ev => {
      if (state.stageLocked) return;
      ev.preventDefault();
      state.orbit.targetDistance = Math.max(7.0, Math.min(21, state.orbit.targetDistance + ev.deltaY * 0.008));
    }, { passive: false });

    const ro = new ResizeObserver(() => {
      if (!state.renderer || !state.camera) return;
      const w = stage.clientWidth;
      const h = stage.clientHeight;
      if (w > 20 && h > 20) {
        state.camera.aspect = w / h;
        state.camera.updateProjectionMatrix();
        state.renderer.setSize(w, h, false);
      }
    });
    ro.observe(stage);
  }

  function animate() {
    requestAnimationFrame(animate);
    if (!state.initialized) return;
    const viewEl = document.getElementById('view-pipeline');
    if (viewEl && viewEl.classList.contains('hidden')) return;

    const dt = Math.min(0.05, state.clock.getDelta());
    const t = state.clock.elapsedTime;

    // Keep stage camera frozen at exact panoramic angle when locked, scaled smoothly for mobile/tablet aspect ratios
    if (state.stageLocked && state.viewMode === 'overview') {
      const aspect = state.camera?.aspect || 2.2;
      const distScale = aspect < 1.85 ? Math.min(1.58, 2.0 / Math.max(0.95, aspect)) : 1.0;
      state.orbit.targetFocus.set(0.15, 0.0, 0);
      state.orbit.targetYaw = -0.02;
      state.orbit.targetPitch = 0.22;
      state.orbit.targetDistance = 13.4 * distScale;
    }

    state.orbit.yaw += (state.orbit.targetYaw - state.orbit.yaw) * 0.085;
    state.orbit.pitch += (state.orbit.targetPitch - state.orbit.pitch) * 0.085;
    state.orbit.distance += (state.orbit.targetDistance - state.orbit.distance) * 0.085;
    state.orbit.focus.lerp(state.orbit.targetFocus, 0.085);

    const cx = state.orbit.focus.x + Math.sin(state.orbit.yaw) * Math.cos(state.orbit.pitch) * state.orbit.distance;
    const cy = state.orbit.focus.y + Math.sin(state.orbit.pitch) * state.orbit.distance;
    const cz = state.orbit.focus.z + Math.cos(state.orbit.yaw) * Math.cos(state.orbit.pitch) * state.orbit.distance;
    state.camera.position.set(cx, cy, cz);
    state.camera.lookAt(state.orbit.focus);

    // Live Phone HUD animation + sweeping laser
    const sweep = (Math.sin(t * (state.scanStatus === 'running' ? 3.0 : 1.3)) + 1) * 0.5;
    state.phoneHud.draw(sweep, state.progressPct, state.activeStep, state.scanStatus, state.stepLabel, state.filename);
    state.phoneGroup.position.y = 0.15 + Math.sin(t * 1.4) * 0.06;
    state.reportGroup.position.y = 0.05 + Math.cos(t * 1.4) * 0.06;

    // Subtle scale lift for selected / hovered portal
    state.portals.forEach(p => {
      const targetScale = (p.num === state.selectedNum || (state.scanStatus === 'running' && p.num === state.activeStep))
        ? 1.16 : p.num === state.hoveredNum ? 1.09 : 1.0;
      p.group.scale.lerp(new THREE.Vector3(targetScale, targetScale, targetScale), 0.15);
    });

    // Lock collimator smoothly onto active scanning portal (or selected portal)
    const lockNum = state.scanStatus === 'running' ? state.activeStep : state.selectedNum;
    const lockPortal = state.portals.find(p => p.num === lockNum);
    if (lockPortal) {
      state.scanCollimator.position.lerp(lockPortal.basePos, 0.14);
      state.scanCollimator.rotation.y += dt * (state.scanStatus === 'running' ? 2.4 : 0.9);
    }

    // Stream packets continuously — noticeably faster while scanning live
    const speedMult = state.scanStatus === 'running' ? 2.2 : 0.95;
    const maxReach = state.scanStatus === 'completed' ? 1.0 : Math.max(0.14, Math.min(1.0, (state.activeStep + 0.5) / 11));
    state.packets.forEach(pkt => {
      pkt.t = (pkt.t + dt * pkt.speed * speedMult) % 1;
      const pt = state.curveMain.getPointAt(pkt.t);
      pkt.mesh.position.copy(pt);
      const ahead = pkt.t > maxReach && state.scanStatus === 'running';
      pkt.mat.opacity = ahead ? 0.2 : 0.95;
      pkt.mesh.scale.setScalar(state.scanStatus === 'running' && !ahead ? 1.2 : 0.88);
    });

    for (let i = state.pulseWaves.length - 1; i >= 0; i--) {
      const w = state.pulseWaves[i];
      w.age += dt;
      const pr = w.age / 0.85;
      if (pr >= 1) {
        state.scene.remove(w.mesh);
        w.mesh.geometry.dispose();
        w.mesh.material.dispose();
        state.pulseWaves.splice(i, 1);
      } else {
        w.mesh.scale.setScalar(1 + pr * 2.2);
        w.mesh.material.opacity = (1 - pr) * 0.88;
      }
    }

    state.renderer.render(state.scene, state.camera);
  }

  function initPipeline3D() {
    if (typeof THREE === 'undefined') return;
    const canvas = document.getElementById('pipeline-3d-canvas');
    const stage = document.getElementById('pipeline-3d-stage');
    if (!canvas || !stage || state.initialized) return;

    buildScene(canvas, stage);
    attachControls(canvas, stage);
    applyStageVisuals();
    animate();
  }

  window.MSA_PIPELINE_3D = {
    init: initPipeline3D,
    focusPhase(num, opts = {}) {
      state.selectedNum = Math.max(1, Math.min(10, Number(num) || 2));
      applyStageVisuals();
      const portal = state.portals.find(p => p.num === state.selectedNum);
      if (portal) {
        spawnPulseWave(portal.basePos, state.scanStatus === 'running' ? COLORS.crimson : COLORS.coral);
        if (opts.flyCamera || state.viewMode === 'follow') {
          state.orbit.targetFocus.copy(portal.basePos).multiplyScalar(0.65);
          state.orbit.targetYaw = portal.basePos.x * 0.04;
          state.orbit.targetPitch = 0.22;
          state.orbit.targetDistance = 8.8;
        }
      }
    },
    setProgress(pct, activeStep, scanStatus, stepLabel, filename) {
      state.progressPct = pct || 0;
      state.activeStep = activeStep || 1;
      state.scanStatus = scanStatus || 'idle';
      if (stepLabel) state.stepLabel = stepLabel;
      if (filename) state.filename = filename;
      applyStageVisuals();
    },
    setViewMode(mode) {
      state.viewMode = mode || 'overview';
      if (mode === 'overview') {
        state.orbit.targetFocus.set(0.15, 0.0, 0);
        state.orbit.targetYaw = -0.02;
        state.orbit.targetPitch = 0.22;
        state.orbit.targetDistance = 13.4;
      } else if (mode === 'topdown') {
        state.orbit.targetFocus.set(0, 0, 0);
        state.orbit.targetYaw = 0;
        state.orbit.targetPitch = 1.15;
        state.orbit.targetDistance = 14.8;
      } else if (mode === 'follow') {
        this.focusPhase(state.selectedNum, { flyCamera: true });
      }
    },
    setStageLocked(locked) {
      state.stageLocked = Boolean(locked);
      if (state.stageLocked) {
        this.setViewMode('overview');
      }
      return state.stageLocked;
    },
    isStageLocked() {
      return state.stageLocked;
    },
    pulseAll() {
      state.portals.forEach((p, idx) => {
        if (idx % 2 === 0 || p.num === state.selectedNum) {
          spawnPulseWave(p.basePos, p.num === state.selectedNum ? COLORS.crimson : COLORS.emerald);
        }
      });
    }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initPipeline3D);
  } else {
    initPipeline3D();
  }
})();
