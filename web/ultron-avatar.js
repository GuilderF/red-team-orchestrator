/* Ultron — avatar 3D (Three.js). Robô angular com núcleo pulsante, olhos que
   escaneiam, anéis orbitais e reação ao estado da missão (idle/running/done).
   Fallback: se WebGL/three.js não carregar, mantém o avatar CSS. */
(function () {
  if (typeof THREE === 'undefined') return;
  var core = document.getElementById('core');
  var canvas = document.getElementById('avatar3d');
  if (!core || !canvas) return;

  var renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas: canvas, alpha: true, antialias: true });
  } catch (e) { return; }
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.setSize(260, 260, false);

  var scene = new THREE.Scene();
  var camera = new THREE.PerspectiveCamera(35, 1, 0.1, 100);
  camera.position.set(0, 0.4, 9);

  scene.add(new THREE.AmbientLight(0x241006, 1.1));
  var coreLight = new THREE.PointLight(0xff4a12, 1.5, 25);
  coreLight.position.set(0, 0, 1.6);
  scene.add(coreLight);

  var root = new THREE.Group();
  scene.add(root);

  // Cabeça — icosaedro low-poly esticado (crânio angular)
  var metal = new THREE.MeshStandardMaterial({ color: 0x1a0f0a, metalness: 0.85, roughness: 0.35 });
  var head = new THREE.Mesh(new THREE.IcosahedronGeometry(2.05, 1), metal);
  head.scale.set(1, 1.28, 0.95);
  head.position.y = 0.1;
  root.add(head);

  // Placa do visor (face)
  var visor = new THREE.Mesh(
    new THREE.CylinderGeometry(1.3, 1.48, 0.32, 8),
    new THREE.MeshStandardMaterial({ color: 0x0b0605, metalness: 0.9, roughness: 0.2 })
  );
  visor.position.z = 1.55;
  visor.rotation.x = Math.PI / 2;
  root.add(visor);

  // Olhos — fendas emissivas anguladas
  var eyeMat = new THREE.MeshBasicMaterial({ color: 0xff5a12, transparent: true, opacity: 0.85 });
  function makeEye(x) {
    var e = new THREE.Mesh(new THREE.BoxGeometry(0.16, 0.8, 0.08), eyeMat);
    e.position.set(x, 0.32, 1.95);
    e.rotation.z = x < 0 ? 0.3 : -0.3;
    root.add(e);
    return e;
  }
  var eyeL = makeEye(-0.52), eyeR = makeEye(0.52);

  // Núcleo — orb brilhante (assinatura Ultron)
  var coreOrb = new THREE.Mesh(new THREE.SphereGeometry(0.5, 32, 32),
    new THREE.MeshBasicMaterial({ color: 0xff6a20 }));
  coreOrb.position.set(0, -0.52, 1.8);
  root.add(coreOrb);
  var glow = new THREE.Mesh(new THREE.SphereGeometry(0.78, 32, 32),
    new THREE.MeshBasicMaterial({ color: 0xff3a08, transparent: true, opacity: 0.22 }));
  glow.position.copy(coreOrb.position);
  root.add(glow);

  // Anéis orbitais
  function ring(r, tube, tilt, opacity) {
    var m = new THREE.Mesh(new THREE.TorusGeometry(r, tube, 16, 64),
      new THREE.MeshBasicMaterial({ color: 0xff8a30, transparent: true, opacity: opacity }));
    m.rotation.x = tilt;
    root.add(m);
    return m;
  }
  var ring1 = ring(3.05, 0.03, Math.PI / 2, 0.5);
  var ring2 = ring(3.3, 0.02, Math.PI / 2.4, 0.35);
  var ring3 = ring(3.55, 0.015, Math.PI / 1.8, 0.25);

  var mode = 'idle';
  var t = 0;
  function setMode(m) {
    mode = m;
    var c = m === 'done' ? 0x8fe3a0 : 0xff6a20;
    var e = m === 'done' ? 0x8fe3a0 : 0xff5a12;
    var l = m === 'done' ? 0x8fe3a0 : 0xff4a12;
    coreOrb.material.color.setHex(c);
    glow.material.color.setHex(c);
    eyeMat.color.setHex(e);
    coreLight.color.setHex(l);
  }

  // Observa mudança de classe no #core (state-idle/running/done)
  var mo = new MutationObserver(function () {
    var c = core.className || '';
    if (c.indexOf('state-running') >= 0) setMode('running');
    else if (c.indexOf('state-done') >= 0) setMode('done');
    else setMode('idle');
  });
  mo.observe(core, { attributes: true, attributeFilter: ['class'] });
  setMode('idle');

  // Cursor tracking
  var mx = 0, my = 0;
  window.addEventListener('mousemove', function (e) {
    mx = (e.clientX / window.innerWidth) * 2 - 1;
    my = (e.clientY / window.innerHeight) * 2 - 1;
  });

  // Ativa o canvas e esconde o avatar CSS
  core.classList.add('has-3d');

  function animate() {
    requestAnimationFrame(animate);
    t += 0.016;
    var sp = mode === 'running' ? 1.7 : 0.3;
    root.rotation.y += (mx * 0.16 - root.rotation.y) * 0.05 + (mode === 'running' ? 0.01 : 0.004);
    root.rotation.x += (-my * 0.12 - root.rotation.x) * 0.06;
    ring1.rotation.z += 0.016 * sp * 1.6;
    ring2.rotation.z -= 0.016 * sp * 1.2;
    ring3.rotation.z += 0.016 * sp * 0.9;
    var pulse = mode === 'running' ? 1 + Math.sin(t * 9) * 0.16 : 1 + Math.sin(t * 2.2) * 0.08;
    coreOrb.scale.setScalar(pulse);
    glow.scale.setScalar(pulse * 1.06);
    glow.material.opacity = mode === 'running' ? 0.34 : 0.22;
    eyeMat.opacity = mode === 'running' ? 0.65 + Math.sin(t * 10) * 0.3 : 0.55 + Math.sin(t * 1.6) * 0.14;
    coreLight.intensity = mode === 'running' ? 2.6 : 1.5;
    renderer.render(scene, camera);
  }
  animate();
})();
