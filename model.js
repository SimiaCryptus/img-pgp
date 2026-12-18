/**
 * 3D Workbench Model — Visual Key Protocol (img-pgp)
 * A precision-machined cryptographic visual-key seal: dark anodized plinth
 * cradling a beveled brass-rimmed 512x512 pixel-grid medallion with glowing
 * RGBA matrix tiles, an orbiting elliptic-curve commitment ring, and a
 * sculpted brass cryptographic key bit that slowly locks into the seal.
 */
export default function createModel(THREE, opts = {}) {
  const accent = opts.accent ?? 0x58a6ff;
  const group = new THREE.Group();
  group.name = 'VisualKeyProtocolModel';

  const gunmetalMat = new THREE.MeshStandardMaterial({
    color: 0x161c2a,
    metalness: 0.74,
    roughness: 0.3,
  });
  const slateMat = new THREE.MeshStandardMaterial({
    color: 0x0f1522,
    metalness: 0.4,
    roughness: 0.44,
  });
  const brassMat = new THREE.MeshStandardMaterial({
    color: 0xdca84e,
    metalness: 0.88,
    roughness: 0.2,
  });
  const steelMat = new THREE.MeshStandardMaterial({
    color: 0x94a3b8,
    metalness: 0.84,
    roughness: 0.24,
  });
  const accentMat = new THREE.MeshStandardMaterial({
    color: accent,
    emissive: accent,
    emissiveIntensity: 0.72,
    roughness: 0.22,
  });
  const cyanMat = new THREE.MeshStandardMaterial({
    color: 0x06b6d4,
    emissive: 0x06b6d4,
    emissiveIntensity: 0.65,
    roughness: 0.22,
  });
  const emeraldMat = new THREE.MeshStandardMaterial({
    color: 0x22c55e,
    emissive: 0x22c55e,
    emissiveIntensity: 0.8,
    roughness: 0.2,
  });

  // Machined octagonal-feel plinth resting cleanly on y = 0
  const plinth = new THREE.Mesh(new THREE.CylinderGeometry(0.54, 0.58, 0.1, 8), gunmetalMat);
  plinth.position.set(0, 0.05, 0);
  plinth.rotation.y = Math.PI / 8;
  group.add(plinth);

  const plinthRim = new THREE.Mesh(new THREE.TorusGeometry(0.51, 0.016, 12, 32), brassMat);
  plinthRim.rotation.x = Math.PI / 2;
  plinthRim.position.y = 0.102;
  group.add(plinthRim);

  // Brass corner rivets around the plinth
  const rivetGeo = new THREE.CylinderGeometry(0.018, 0.018, 0.022, 12);
  for (let i = 0; i < 4; i++) {
    const angle = (i * Math.PI) / 2 + Math.PI / 4;
    const rivet = new THREE.Mesh(rivetGeo, brassMat);
    rivet.position.set(Math.cos(angle) * 0.44, 0.105, Math.sin(angle) * 0.44);
    group.add(rivet);
  }

  // Twin vertical brass cradle brackets holding the medallion
  for (const sx of [-0.36, 0.36]) {
    const post = new THREE.Mesh(new THREE.BoxGeometry(0.045, 0.36, 0.06), brassMat);
    post.position.set(sx, 0.28, -0.02);
    group.add(post);

    const cap = new THREE.Mesh(new THREE.CylinderGeometry(0.036, 0.036, 0.05, 16), steelMat);
    cap.rotation.z = Math.PI / 2;
    cap.position.set(sx, 0.46, -0.02);
    group.add(cap);
  }

  // Central visual-key medallion assembly (slightly tilted toward viewer)
  const medallion = new THREE.Group();
  medallion.position.set(0, 0.5, -0.02);
  medallion.rotation.x = -0.14;
  group.add(medallion);

  // Outer brass seal bezel & dark slate backing
  const outerBezel = new THREE.Mesh(new THREE.TorusGeometry(0.34, 0.034, 16, 40), brassMat);
  medallion.add(outerBezel);

  const innerRing = new THREE.Mesh(new THREE.TorusGeometry(0.285, 0.012, 12, 36), accentMat);
  innerRing.position.z = 0.022;
  medallion.add(innerRing);

  const discBack = new THREE.Mesh(new THREE.CylinderGeometry(0.32, 0.32, 0.05, 36), slateMat);
  discBack.rotation.x = Math.PI / 2;
  medallion.add(discBack);

  // 4x4 illuminated pixel-grid matrix (representing the 512x512 canonical RGBA canvas)
  const pixelTiles = [];
  const gridPalette = [accent, 0x06b6d4, 0x22c55e, 0x3b82f6, 0x38bdf8, 0xa855f7];
  const tileGeo = new THREE.BoxGeometry(0.068, 0.068, 0.024);
  for (let row = 0; row < 4; row++) {
    for (let col = 0; col < 4; col++) {
      const idx = row * 4 + col;
      const c = gridPalette[(row * 3 + col * 2) % gridPalette.length];
      const mat = new THREE.MeshStandardMaterial({
        color: c,
        emissive: c,
        emissiveIntensity: 0.45,
        metalness: 0.25,
        roughness: 0.28,
      });
      const tile = new THREE.Mesh(tileGeo, mat);
      tile.position.set((col - 1.5) * 0.084, (1.5 - row) * 0.084, 0.03);
      medallion.add(tile);
      pixelTiles.push({ tile, mat, idx });
    }
  }

  // Orbiting elliptic-curve commitment ring (representing P = Q + tG)
  const orbitRing = new THREE.Group();
  orbitRing.position.set(0, 0.5, -0.02);
  group.add(orbitRing);

  const orbitTrack = new THREE.Mesh(new THREE.TorusGeometry(0.43, 0.009, 10, 48), cyanMat);
  orbitTrack.rotation.x = Math.PI / 2.6;
  orbitRing.add(orbitTrack);

  // Two glowing curve points (Q and P) traveling along the commitment ring
  const pointQ = new THREE.Mesh(new THREE.SphereGeometry(0.03, 14, 14), accentMat);
  pointQ.position.set(0.43, 0, 0);
  orbitTrack.add(pointQ);

  const pointP = new THREE.Mesh(new THREE.SphereGeometry(0.034, 14, 14), emeraldMat);
  pointP.position.set(-0.43, 0, 0);
  orbitTrack.add(pointP);

  // Sculpted brass cryptographic key resting across the front-right of the plinth
  const keyGroup = new THREE.Group();
  keyGroup.position.set(0.24, 0.145, 0.27);
  keyGroup.rotation.y = -0.42;
  group.add(keyGroup);

  const keyBow = new THREE.Mesh(new THREE.TorusGeometry(0.068, 0.018, 12, 24), brassMat);
  keyBow.rotation.x = Math.PI / 2;
  keyBow.position.set(-0.14, 0, 0);
  keyGroup.add(keyBow);

  const keyShaft = new THREE.Mesh(new THREE.CylinderGeometry(0.015, 0.015, 0.26, 12), steelMat);
  keyShaft.rotation.z = Math.PI / 2;
  keyShaft.position.set(0.04, 0, 0);
  keyGroup.add(keyShaft);

  const tooth1 = new THREE.Mesh(new THREE.BoxGeometry(0.022, 0.016, 0.045), brassMat);
  tooth1.position.set(0.11, 0, 0.024);
  keyGroup.add(tooth1);

  const tooth2 = new THREE.Mesh(new THREE.BoxGeometry(0.022, 0.016, 0.032), brassMat);
  tooth2.position.set(0.15, 0, 0.018);
  keyGroup.add(tooth2);

  // Small emerald verification status jewel on front-left of plinth
  const jewelBase = new THREE.Mesh(new THREE.CylinderGeometry(0.055, 0.064, 0.032, 16), brassMat);
  jewelBase.position.set(-0.28, 0.116, 0.26);
  group.add(jewelBase);

  const jewel = new THREE.Mesh(new THREE.OctahedronGeometry(0.042, 0), emeraldMat);
  jewel.position.set(-0.28, 0.155, 0.26);
  group.add(jewel);

  function animate(t, _dt, state = {}) {
    const speed = state.hovered || state.selected ? 2.0 : 0.85;

    // Gentle breathing tilt on the visual-key medallion
    medallion.rotation.y = Math.sin(t * 0.7 * speed) * 0.16;

    // Rotate elliptic-curve commitment ring and spin verification jewel
    orbitTrack.rotation.z = t * 0.75 * speed;
    jewel.rotation.y = t * 1.4 * speed;

    // Subtle key float
    keyGroup.position.y = 0.145 + Math.sin(t * 1.5 * speed) * 0.012;

    // Shimmer across the 4x4 pixel-grid matrix (cryptographic hash scan)
    for (let i = 0; i < pixelTiles.length; i++) {
      const { tile, mat, idx } = pixelTiles[i];
      const wave = 0.5 + 0.5 * Math.sin(t * 2.2 * speed + idx * 0.55);
      mat.emissiveIntensity = 0.28 + wave * 0.72;
      tile.position.z = 0.028 + wave * 0.014;
    }
  }

  group.userData.animate = animate;
  return { group, animate };
}
