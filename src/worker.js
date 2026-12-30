import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { sign as jwtSign, verify as jwtVerify } from 'hono/jwt';
import { neon } from '@neondatabase/serverless';
import bcrypt from 'bcryptjs';

const app = new Hono();

// ---------------------------------------------------------------------------
// CORS
// ---------------------------------------------------------------------------
app.use(
  '*',
  cors({
    origin: '*',
    allowMethods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowHeaders: ['Content-Type', 'Authorization'],
  })
);

// ---------------------------------------------------------------------------
// DB helper (Neon HTTP serverless)
// ---------------------------------------------------------------------------
const getSql = (c) => {
  const dbUrl = c.env?.DATABASE_URL;
  if (!dbUrl) {
    throw new Error('DATABASE_URL no configurada en las variables de entorno');
  }
  return neon(dbUrl);
};

// ---------------------------------------------------------------------------
// Password hashing: fast Web Crypto PBKDF2 + legacy bcryptjs fallback
// ---------------------------------------------------------------------------
const toHex = (bytes) =>
  Array.from(new Uint8Array(bytes))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

const fromHex = (hex) => {
  const arr = new Uint8Array(hex.length / 2);
  for (let i = 0; i < arr.length; i++) {
    arr[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return arr;
};

const hashPassword = async (password) => {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    key,
    256
  );
  return `pbkdf2_sha256$${toHex(salt)}$${toHex(bits)}`;
};

const verifyPassword = async (password, storedHash) => {
  if (!storedHash) return { valid: false, needsRehash: false };

  if (storedHash.startsWith('pbkdf2_sha256$')) {
    const [, saltHex, hashHex] = storedHash.split('$');
    if (!saltHex || !hashHex) return { valid: false, needsRehash: false };
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(password),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: fromHex(saltHex), iterations: 100000, hash: 'SHA-256' },
      key,
      256
    );
    return { valid: toHex(bits) === hashHex, needsRehash: false };
  }

  // Fallback para hashes bcrypt existentes ($2a$ / $2b$)
  if (storedHash.startsWith('$2')) {
    const valid = await bcrypt.compare(password, storedHash);
    return { valid, needsRehash: valid };
  }

  return { valid: false, needsRehash: false };
};

// ---------------------------------------------------------------------------
// JWT helpers
// ---------------------------------------------------------------------------
const sanitizeUser = (row) => {
  if (!row) return null;
  const { password, ...safe } = row;
  return safe;
};

const signUserToken = async (user, env) => {
  const safeUser = sanitizeUser(user);
  const secret = env?.TOKEN_SECRET || 'default_dev_secret';
  const now = Math.floor(Date.now() / 1000);
  return jwtSign(
    {
      user: safeUser,
      iat: now,
      exp: now + 60 * 60 * 24 * 7, // 7 días
    },
    secret,
    'HS256'
  );
};

const verifyJWT = async (c, next) => {
  const authHeader = c.req.header('authorization') || c.req.header('Authorization');
  if (!authHeader?.startsWith('Bearer ')) {
    return c.text('Unauthorized', 401);
  }
  const token = authHeader.slice(7).trim();
  const secret = c.env?.TOKEN_SECRET || 'default_dev_secret';
  try {
    const decoded = await jwtVerify(token, secret, 'HS256');
    c.set('user', decoded.user);
    await next();
  } catch {
    return c.text('Forbidden', 403);
  }
};

const requireRole = (roles) => {
  const allowed = Array.isArray(roles) ? roles : [roles];
  return async (c, next) => {
    const user = c.get('user');
    if (!allowed.includes(user?.role)) {
      return c.json({ message: 'No autorizado' }, 403);
    }
    await next();
  };
};

// ---------------------------------------------------------------------------
// Formatters matching Sequelize JSON output
// ---------------------------------------------------------------------------
const formatProduct = (row, categoryMap, imagesMap) => {
  const category =
    row.categoryId != null ? categoryMap.get(row.categoryId) || null : null;
  const images = imagesMap.get(row.id) || [];
  return {
    id: row.id,
    title: row.title,
    price: Number(row.price),
    stock: Number(row.stock),
    description: row.description,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    categoryId: row.categoryId,
    category,
    images,
    specs: {
      dimensions: row.dimensions ?? null,
      brand: row.brand ?? null,
      color: row.color ?? null,
      material: row.material ?? null,
    },
  };
};

const hydrateProducts = async (sql, productRows) => {
  if (!productRows.length) return [];
  const productIds = productRows.map((p) => p.id);
  const categoryIds = [
    ...new Set(productRows.map((p) => p.categoryId).filter((id) => id != null)),
  ];

  const [catRows, imgRows] = await Promise.all([
    categoryIds.length
      ? sql`SELECT id, name, "createdAt", "updatedAt" FROM "categories" WHERE id = ANY(${categoryIds})`
      : Promise.resolve([]),
    sql`SELECT id, url, "productId" FROM "images" WHERE "productId" = ANY(${productIds}) ORDER BY id ASC`,
  ]);

  const categoryMap = new Map(catRows.map((c) => [c.id, c]));
  const imagesMap = new Map();
  for (const img of imgRows) {
    if (!imagesMap.has(img.productId)) imagesMap.set(img.productId, []);
    imagesMap.get(img.productId).push(img);
  }

  return productRows.map((p) => formatProduct(p, categoryMap, imagesMap));
};

const fetchHydratedCart = async (sql, userId, productIdFilter = null) => {
  const cartRows = productIdFilter
    ? await sql`SELECT id, quantity, "userId", "productId", "createdAt", "updatedAt" FROM "cartItems" WHERE "userId" = ${userId} AND "productId" = ${productIdFilter} ORDER BY id ASC`
    : await sql`SELECT id, quantity, "userId", "productId", "createdAt", "updatedAt" FROM "cartItems" WHERE "userId" = ${userId} ORDER BY id ASC`;

  if (!cartRows.length) return [];
  const productIds = [...new Set(cartRows.map((r) => r.productId).filter(Boolean))];
  const prodRows = productIds.length
    ? await sql`SELECT * FROM "products" WHERE id = ANY(${productIds})`
    : [];
  const hydrated = await hydrateProducts(sql, prodRows);
  const prodMap = new Map(hydrated.map((p) => [p.id, p]));

  return cartRows.map((row) => ({
    ...row,
    quantity: Number(row.quantity) || 1,
    product: prodMap.get(row.productId) || null,
  }));
};

// ---------------------------------------------------------------------------
// Cloudinary signed REST helpers (no Node fs / no multer)
// ---------------------------------------------------------------------------
const sha1Hex = async (text) => {
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return toHex(buf);
};

const uploadToCloudinary = async (file, env) => {
  const cloudName = env.CLOUDINARY_CLOUD_NAME;
  const apiKey = env.CLOUDINARY_API_KEY;
  const apiSecret = env.CLOUDINARY_API_SECRET;
  if (!cloudName || !apiKey || !apiSecret) {
    throw new Error('Cloudinary no está configurado');
  }

  const timestamp = Math.floor(Date.now() / 1000);
  const rawName = (file.name || `img_${timestamp}`).replace(/\.[^.]+$/, '');
  const cleanName = rawName.replace(/[^a-zA-Z0-9_-]/g, '_') || `img_${timestamp}`;
  const publicId = `node_app/${cleanName}_${timestamp}`;

  const signatureBase = `public_id=${publicId}&timestamp=${timestamp}${apiSecret}`;
  const signature = await sha1Hex(signatureBase);

  const form = new FormData();
  form.append('file', file);
  form.append('api_key', apiKey);
  form.append('timestamp', String(timestamp));
  form.append('public_id', publicId);
  form.append('signature', signature);

  const res = await fetch(`https://api.cloudinary.com/v1_1/${cloudName}/image/upload`, {
    method: 'POST',
    body: form,
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error?.message || 'Error subiendo imagen a Cloudinary');
  }
  return data.secure_url || data.url;
};

const deleteFromCloudinary = async (url, env) => {
  const cloudName = env.CLOUDINARY_CLOUD_NAME;
  const apiKey = env.CLOUDINARY_API_KEY;
  const apiSecret = env.CLOUDINARY_API_SECRET;
  if (!cloudName || !apiKey || !apiSecret || !url) return;

  try {
    const parts = url.split('node_app');
    if (parts.length < 2) return;
    const publicId = 'node_app' + parts[1].split('.')[0];
    const timestamp = Math.floor(Date.now() / 1000);
    const signature = await sha1Hex(`public_id=${publicId}&timestamp=${timestamp}${apiSecret}`);

    const form = new FormData();
    form.append('public_id', publicId);
    form.append('api_key', apiKey);
    form.append('timestamp', String(timestamp));
    form.append('signature', signature);

    await fetch(`https://api.cloudinary.com/v1_1/${cloudName}/image/destroy`, {
      method: 'POST',
      body: form,
    });
  } catch (err) {
    console.warn('Cloudinary destroy error:', err?.message);
  }
};

// ---------------------------------------------------------------------------
// Health & root
// ---------------------------------------------------------------------------
app.get('/', (c) => c.text('Welcome to express!'));
app.get('/health', (c) => c.text('OK'));

// ---------------------------------------------------------------------------
// Categories
// ---------------------------------------------------------------------------
app.get('/categories', async (c) => {
  const sql = getSql(c);
  const rows = await sql`SELECT id, name, "createdAt", "updatedAt" FROM "categories" ORDER BY id ASC`;
  return c.json(rows);
});

app.get('/categories/:id', async (c) => {
  const sql = getSql(c);
  const id = parseInt(c.req.param('id'), 10);
  const rows = await sql`SELECT id, name, "createdAt", "updatedAt" FROM "categories" WHERE id = ${id}`;
  if (!rows.length) return c.body(null, 404);
  return c.json(rows[0]);
});

app.post('/categories', verifyJWT, async (c) => {
  const sql = getSql(c);
  const body = await c.req.json();
  if (!body?.name) return c.json({ message: 'name es requerido' }, 400);
  const now = new Date().toISOString();
  const rows = await sql`
    INSERT INTO "categories" (name, "createdAt", "updatedAt")
    VALUES (${String(body.name).trim()}, ${now}, ${now})
    RETURNING id, name, "createdAt", "updatedAt"
  `;
  return c.json(rows[0], 201);
});

app.put('/categories/:id', verifyJWT, async (c) => {
  const sql = getSql(c);
  const id = parseInt(c.req.param('id'), 10);
  const body = await c.req.json();
  const now = new Date().toISOString();
  const rows = await sql`
    UPDATE "categories"
    SET name = COALESCE(${body?.name ?? null}, name), "updatedAt" = ${now}
    WHERE id = ${id}
    RETURNING id, name, "createdAt", "updatedAt"
  `;
  if (!rows.length) return c.body(null, 404);
  return c.json(rows[0]);
});

app.delete('/categories/:id', verifyJWT, async (c) => {
  const sql = getSql(c);
  const id = parseInt(c.req.param('id'), 10);
  await sql`DELETE FROM "categories" WHERE id = ${id}`;
  return c.body(null, 204);
});

// ---------------------------------------------------------------------------
// Products
// ---------------------------------------------------------------------------
const unpackProductSpecs = (body) => {
  const data = { ...body };
  if (data.specs && typeof data.specs === 'object') {
    if (data.specs.dimensions !== undefined) data.dimensions = data.specs.dimensions;
    if (data.specs.brand !== undefined) data.brand = data.specs.brand;
    if (data.specs.color !== undefined) data.color = data.specs.color;
    if (data.specs.material !== undefined) data.material = data.specs.material;
  }
  return data;
};

app.get('/products', async (c) => {
  const sql = getSql(c);
  const categoryIdParam = c.req.query('categoryId');
  const titleParam = c.req.query('title');
  const descriptionParam = c.req.query('description');
  const offsetParam = c.req.query('offset');
  const perPageParam = c.req.query('perPage');

  const categoryId =
    categoryIdParam && !Number.isNaN(parseInt(categoryIdParam, 10))
      ? parseInt(categoryIdParam, 10)
      : null;
  const titleLike = titleParam ? `%${titleParam}%` : null;
  const descLike = descriptionParam ? `%${descriptionParam}%` : null;
  const offset =
    offsetParam !== undefined && !Number.isNaN(parseInt(offsetParam, 10))
      ? parseInt(offsetParam, 10)
      : 0;
  const limit =
    perPageParam !== undefined && !Number.isNaN(parseInt(perPageParam, 10))
      ? parseInt(perPageParam, 10)
      : null;

  const allMatching = await sql`
    SELECT * FROM "products"
    WHERE (${categoryId}::int IS NULL OR "categoryId" = ${categoryId})
      AND (${titleLike}::text IS NULL OR title ILIKE ${titleLike})
      AND (${descLike}::text IS NULL OR description ILIKE ${descLike})
    ORDER BY id ASC
  `;

  const total = allMatching.length;
  const sliced =
    limit !== null ? allMatching.slice(offset, offset + limit) : allMatching.slice(offset);

  const results = await hydrateProducts(sql, sliced);
  return c.json({ total, results });
});

app.get('/products/:id', async (c) => {
  const sql = getSql(c);
  const id = parseInt(c.req.param('id'), 10);
  const rows = await sql`SELECT * FROM "products" WHERE id = ${id}`;
  if (!rows.length) return c.body(null, 404);
  const [hydrated] = await hydrateProducts(sql, rows);
  return c.json(hydrated);
});

app.post('/products', verifyJWT, async (c) => {
  const sql = getSql(c);
  const body = unpackProductSpecs(await c.req.json());
  if (!body.title || body.price === undefined || body.stock === undefined || !body.description) {
    return c.json({ message: 'title, price, stock y description son requeridos' }, 400);
  }
  const now = new Date().toISOString();
  const rows = await sql`
    INSERT INTO "products" (title, price, stock, description, dimensions, brand, color, material, "categoryId", "createdAt", "updatedAt")
    VALUES (
      ${String(body.title).trim()},
      ${Number(body.price)},
      ${parseInt(body.stock, 10) || 0},
      ${String(body.description)},
      ${body.dimensions ?? null},
      ${body.brand ?? null},
      ${body.color ?? null},
      ${body.material ?? null},
      ${body.categoryId ? parseInt(body.categoryId, 10) : null},
      ${now},
      ${now}
    )
    RETURNING *
  `;
  const [hydrated] = await hydrateProducts(sql, rows);
  return c.json(hydrated, 201);
});

app.put('/products/:id', verifyJWT, async (c) => {
  const sql = getSql(c);
  const id = parseInt(c.req.param('id'), 10);
  const existing = await sql`SELECT * FROM "products" WHERE id = ${id}`;
  if (!existing.length) return c.body(null, 404);
  const cur = existing[0];
  const body = unpackProductSpecs(await c.req.json());
  const now = new Date().toISOString();

  const rows = await sql`
    UPDATE "products"
    SET
      title = ${body.title !== undefined ? String(body.title).trim() : cur.title},
      price = ${body.price !== undefined ? Number(body.price) : cur.price},
      stock = ${body.stock !== undefined ? parseInt(body.stock, 10) : cur.stock},
      description = ${body.description !== undefined ? String(body.description) : cur.description},
      dimensions = ${body.dimensions !== undefined ? body.dimensions : cur.dimensions},
      brand = ${body.brand !== undefined ? body.brand : cur.brand},
      color = ${body.color !== undefined ? body.color : cur.color},
      material = ${body.material !== undefined ? body.material : cur.material},
      "categoryId" = ${body.categoryId !== undefined ? (body.categoryId ? parseInt(body.categoryId, 10) : null) : cur.categoryId},
      "updatedAt" = ${now}
    WHERE id = ${id}
    RETURNING *
  `;
  const [hydrated] = await hydrateProducts(sql, rows);
  return c.json(hydrated);
});

app.delete('/products/:id', verifyJWT, async (c) => {
  const sql = getSql(c);
  const id = parseInt(c.req.param('id'), 10);
  await sql`DELETE FROM "products" WHERE id = ${id}`;
  return c.body(null, 204);
});

// ---------------------------------------------------------------------------
// Images (Cloudinary)
// ---------------------------------------------------------------------------
app.get('/images', async (c) => {
  const sql = getSql(c);
  const rows = await sql`SELECT id, url, "productId" FROM "images" ORDER BY id ASC`;
  return c.json(rows);
});

app.post('/images', verifyJWT, async (c) => {
  const sql = getSql(c);
  const formData = await c.req.formData();
  const file = formData.get('image');
  const productIdRaw = formData.get('productId');

  if (!file || typeof file === 'string') {
    return c.json({ message: 'Archivo de imagen requerido (campo image)' }, 400);
  }

  const url = await uploadToCloudinary(file, c.env);
  const productId = productIdRaw ? parseInt(String(productIdRaw), 10) : null;
  const rows = await sql`
    INSERT INTO "images" (url, "productId")
    VALUES (${url}, ${Number.isNaN(productId) ? null : productId})
    RETURNING id, url, "productId"
  `;
  return c.json(rows[0], 201);
});

app.delete('/images/:id', verifyJWT, async (c) => {
  const sql = getSql(c);
  const id = parseInt(c.req.param('id'), 10);
  const rows = await sql`SELECT id, url FROM "images" WHERE id = ${id}`;
  if (!rows.length) return c.json({ message: 'image not found' }, 404);
  await deleteFromCloudinary(rows[0].url, c.env);
  await sql`DELETE FROM "images" WHERE id = ${id}`;
  return c.body(null, 204);
});

// ---------------------------------------------------------------------------
// Users & Auth (Local + Google OAuth + GitHub OAuth)
// ---------------------------------------------------------------------------
const createUserHandler = async (c, isAdminRoute = false) => {
  const sql = getSql(c);
  const body = await c.req.json();
  const { firstName, lastName = '', email, password, gender = 'OTHER', role } = body || {};

  if (!firstName || !email || !password) {
    return c.json({ message: 'Nombre, correo y contraseña son obligatorios' }, 400);
  }

  const normalizedEmail = String(email).trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) {
    return c.json({ message: 'El correo electrónico no es válido' }, 400);
  }

  const existing = await sql`SELECT id FROM "users" WHERE email = ${normalizedEmail}`;
  if (existing.length) {
    return c.json({ message: 'Este correo electrónico ya está registrado' }, 409);
  }

  const allowedRoles = ['admin', 'seller', 'warehouse', 'user'];
  const assignedRole =
    isAdminRoute && allowedRoles.includes(role) ? role : 'user';
  const safeGender = ['MALE', 'FEMALE', 'OTHER'].includes(gender) ? gender : 'OTHER';
  const encryptedPassword = await hashPassword(String(password));
  const now = new Date().toISOString();

  const rows = await sql`
    INSERT INTO "users" ("firstName", "lastName", email, password, gender, role, "authProvider", "createdAt", "updatedAt")
    VALUES (${String(firstName).trim()}, ${String(lastName || '').trim()}, ${normalizedEmail}, ${encryptedPassword}, ${safeGender}, ${assignedRole}, 'local', ${now}, ${now})
    RETURNING *
  `;
  const user = sanitizeUser(rows[0]);
  const token = await signUserToken(user, c.env);
  return c.json({ ...user, token }, 201);
};

app.get('/users', verifyJWT, requireRole('admin'), async (c) => {
  const sql = getSql(c);
  const rows = await sql`SELECT * FROM "users" ORDER BY id ASC`;
  return c.json(rows.map(sanitizeUser));
});

app.post('/users', (c) => createUserHandler(c, false));
app.post('/users/admin', verifyJWT, requireRole('admin'), (c) => createUserHandler(c, true));

app.post('/users/login', async (c) => {
  const sql = getSql(c);
  const { email, password } = (await c.req.json()) || {};
  if (!email || !password) {
    return c.json({ message: 'Correo y contraseña requeridos' }, 400);
  }

  const normalizedEmail = String(email).trim().toLowerCase();
  const rows = await sql`SELECT * FROM "users" WHERE LOWER(email) = ${normalizedEmail} LIMIT 1`;
  if (!rows.length) {
    return c.json({ message: 'Credenciales incorrectas' }, 401);
  }

  const userRow = rows[0];
  if (!userRow.password) {
    return c.json(
      {
        message: `Esta cuenta fue creada con ${userRow.authProvider || 'OAuth'}. Inicia sesión con ese proveedor.`,
      },
      401
    );
  }

  const { valid, needsRehash } = await verifyPassword(String(password), userRow.password);
  if (!valid) {
    return c.json({ message: 'Credenciales incorrectas' }, 401);
  }

  if (needsRehash) {
    const newHash = await hashPassword(String(password));
    await sql`UPDATE "users" SET password = ${newHash}, "updatedAt" = ${new Date().toISOString()} WHERE id = ${userRow.id}`;
  }

  const user = sanitizeUser(userRow);
  const token = await signUserToken(user, c.env);
  return c.json({ user, token });
});

app.post('/users/oauth/google', async (c) => {
  const sql = getSql(c);
  const { credential, accessToken } = (await c.req.json()) || {};
  if (!credential && !accessToken) {
    return c.json({ message: 'Se requiere el token de Google' }, 400);
  }

  let profile = null;
  if (credential) {
    const googleRes = await fetch(
      `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(credential)}`
    );
    if (!googleRes.ok) {
      return c.json({ message: 'Token de Google inválido o expirado' }, 401);
    }
    const payload = await googleRes.json();
    if (c.env?.GOOGLE_CLIENT_ID && payload.aud !== c.env.GOOGLE_CLIENT_ID) {
      return c.json({ message: 'El token de Google no corresponde a esta aplicación' }, 401);
    }
    profile = {
      email: payload.email,
      firstName: payload.given_name || payload.name?.split(' ')[0] || 'Usuario',
      lastName: payload.family_name || payload.name?.split(' ').slice(1).join(' ') || '',
      providerId: payload.sub,
      avatar: payload.picture || null,
    };
  } else {
    const userInfoRes = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!userInfoRes.ok) {
      return c.json({ message: 'Access token de Google inválido' }, 401);
    }
    const payload = await userInfoRes.json();
    profile = {
      email: payload.email,
      firstName: payload.given_name || payload.name?.split(' ')[0] || 'Usuario',
      lastName: payload.family_name || payload.name?.split(' ').slice(1).join(' ') || '',
      providerId: payload.sub,
      avatar: payload.picture || null,
    };
  }

  if (!profile?.email) {
    return c.json({ message: 'No se pudo obtener el correo de Google' }, 400);
  }

  const normalizedEmail = profile.email.trim().toLowerCase();
  const now = new Date().toISOString();
  let rows = await sql`SELECT * FROM "users" WHERE LOWER(email) = ${normalizedEmail} LIMIT 1`;

  if (!rows.length) {
    rows = await sql`
      INSERT INTO "users" ("firstName", "lastName", email, password, gender, role, "authProvider", "providerId", avatar, "createdAt", "updatedAt")
      VALUES (${profile.firstName}, ${profile.lastName}, ${normalizedEmail}, NULL, 'OTHER', 'user', 'google', ${profile.providerId}, ${profile.avatar}, ${now}, ${now})
      RETURNING *
    `;
  } else {
    const cur = rows[0];
    if ((!cur.providerId && profile.providerId) || (!cur.avatar && profile.avatar)) {
      rows = await sql`
        UPDATE "users"
        SET "providerId" = COALESCE("providerId", ${profile.providerId}),
            avatar = COALESCE(avatar, ${profile.avatar}),
            "updatedAt" = ${now}
        WHERE id = ${cur.id}
        RETURNING *
      `;
    }
  }

  const user = sanitizeUser(rows[0]);
  const token = await signUserToken(user, c.env);
  return c.json({ user, token });
});

app.post('/users/oauth/github', async (c) => {
  const sql = getSql(c);
  const { code, redirectUri } = (await c.req.json()) || {};
  if (!code) {
    return c.json({ message: 'Se requiere el código de autorización de GitHub' }, 400);
  }

  const clientId = c.env?.GITHUB_CLIENT_ID;
  const clientSecret = c.env?.GITHUB_CLIENT_SECRET;
  if (!clientId || !clientSecret) {
    return c.json({ message: 'GitHub OAuth no está configurado en el servidor' }, 503);
  }

  const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      client_id: clientId,
      client_secret: clientSecret,
      code,
      ...(redirectUri ? { redirect_uri: redirectUri } : {}),
    }),
  });
  const tokenData = await tokenRes.json();
  if (!tokenData.access_token) {
    return c.json({ message: 'No se pudo autenticar con GitHub' }, 401);
  }

  const headers = {
    Authorization: `Bearer ${tokenData.access_token}`,
    Accept: 'application/vnd.github+json',
    'User-Agent': 'backend-ecommerce-worker',
  };

  const userRes = await fetch('https://api.github.com/user', { headers });
  if (!userRes.ok) {
    return c.json({ message: 'No se pudo obtener el perfil de GitHub' }, 401);
  }
  const ghUser = await userRes.json();

  let email = ghUser.email;
  if (!email) {
    const emailsRes = await fetch('https://api.github.com/user/emails', { headers });
    if (emailsRes.ok) {
      const emails = await emailsRes.json();
      const primary =
        emails.find((e) => e.primary && e.verified) ||
        emails.find((e) => e.verified) ||
        emails[0];
      email = primary?.email;
    }
  }

  if (!email) {
    return c.json({ message: 'Tu cuenta de GitHub no tiene un correo verificado visible' }, 400);
  }

  const fullName = (ghUser.name || ghUser.login || 'Usuario').trim();
  const [firstName, ...rest] = fullName.split(' ');
  const lastName = rest.join(' ');
  const normalizedEmail = email.trim().toLowerCase();
  const now = new Date().toISOString();

  let rows = await sql`SELECT * FROM "users" WHERE LOWER(email) = ${normalizedEmail} LIMIT 1`;
  if (!rows.length) {
    rows = await sql`
      INSERT INTO "users" ("firstName", "lastName", email, password, gender, role, "authProvider", "providerId", avatar, "createdAt", "updatedAt")
      VALUES (${firstName}, ${lastName}, ${normalizedEmail}, NULL, 'OTHER', 'user', 'github', ${String(ghUser.id)}, ${ghUser.avatar_url || null}, ${now}, ${now})
      RETURNING *
    `;
  } else {
    const cur = rows[0];
    if (!cur.providerId || (!cur.avatar && ghUser.avatar_url)) {
      rows = await sql`
        UPDATE "users"
        SET "providerId" = COALESCE("providerId", ${String(ghUser.id)}),
            avatar = COALESCE(avatar, ${ghUser.avatar_url || null}),
            "updatedAt" = ${now}
        WHERE id = ${cur.id}
        RETURNING *
      `;
    }
  }

  const user = sanitizeUser(rows[0]);
  const token = await signUserToken(user, c.env);
  return c.json({ user, token });
});

app.get('/users/me', verifyJWT, async (c) => {
  const sql = getSql(c);
  const user = c.get('user');
  const rows = await sql`SELECT * FROM "users" WHERE id = ${user.id}`;
  if (!rows.length) return c.body(null, 404);
  return c.json(sanitizeUser(rows[0]));
});

app.get('/users/:id', verifyJWT, async (c) => {
  const sql = getSql(c);
  const id = parseInt(c.req.param('id'), 10);
  const rows = await sql`SELECT * FROM "users" WHERE id = ${id}`;
  if (!rows.length) return c.body(null, 404);
  return c.json(sanitizeUser(rows[0]));
});

app.put('/users/:id', verifyJWT, async (c) => {
  const sql = getSql(c);
  const id = parseInt(c.req.param('id'), 10);
  const authUser = c.get('user');
  if (authUser.role !== 'admin' && Number(authUser.id) !== id) {
    return c.json({ message: 'No autorizado' }, 403);
  }
  const existing = await sql`SELECT * FROM "users" WHERE id = ${id}`;
  if (!existing.length) return c.body(null, 404);
  const cur = existing[0];
  const body = (await c.req.json()) || {};
  const now = new Date().toISOString();

  const rows = await sql`
    UPDATE "users"
    SET
      "firstName" = ${body.firstName !== undefined ? body.firstName : cur.firstName},
      "lastName" = ${body.lastName !== undefined ? body.lastName : cur.lastName},
      email = ${body.email !== undefined ? String(body.email).trim().toLowerCase() : cur.email},
      gender = ${body.gender !== undefined ? body.gender : cur.gender},
      role = ${body.role !== undefined && authUser.role === 'admin' ? body.role : cur.role},
      "updatedAt" = ${now}
    WHERE id = ${id}
    RETURNING *
  `;
  return c.json(sanitizeUser(rows[0]));
});

app.delete('/users/:id', verifyJWT, async (c) => {
  const sql = getSql(c);
  const id = parseInt(c.req.param('id'), 10);
  const authUser = c.get('user');
  if (authUser.role !== 'admin' && Number(authUser.id) !== id) {
    return c.json({ message: 'No autorizado' }, 403);
  }
  await sql`DELETE FROM "users" WHERE id = ${id}`;
  return c.body(null, 204);
});

// ---------------------------------------------------------------------------
// CartItems (Scoped to authenticated user + atomic /merge)
// ---------------------------------------------------------------------------
app.get('/cartItems', verifyJWT, async (c) => {
  const sql = getSql(c);
  const user = c.get('user');
  const productIdParam = c.req.query('productId');
  const productId = productIdParam ? parseInt(productIdParam, 10) : null;
  const results = await fetchHydratedCart(
    sql,
    user.id,
    productId && !Number.isNaN(productId) ? productId : null
  );
  return c.json(results);
});

app.post('/cartItems', verifyJWT, async (c) => {
  const sql = getSql(c);
  const user = c.get('user');
  const { productId, quantity = 1, mode = 'increment' } = (await c.req.json()) || {};
  const pid = parseInt(productId, 10);
  const parsedQty = Math.max(1, parseInt(quantity, 10) || 1);

  if (!pid || Number.isNaN(pid)) {
    return c.json({ message: 'productId es requerido' }, 400);
  }

  const prod = await sql`SELECT id FROM "products" WHERE id = ${pid}`;
  if (!prod.length) {
    return c.json({ message: 'Producto no encontrado' }, 404);
  }

  const now = new Date().toISOString();
  const existing = await sql`
    SELECT id, quantity FROM "cartItems" WHERE "userId" = ${user.id} AND "productId" = ${pid} LIMIT 1
  `;

  if (existing.length) {
    const newQty =
      mode === 'replace' ? parsedQty : (Number(existing[0].quantity) || 0) + parsedQty;
    await sql`
      UPDATE "cartItems" SET quantity = ${newQty}, "updatedAt" = ${now} WHERE id = ${existing[0].id}
    `;
    const [hydrated] = await fetchHydratedCart(sql, user.id, pid);
    return c.json(hydrated, 200);
  }

  await sql`
    INSERT INTO "cartItems" (quantity, "userId", "productId", "createdAt", "updatedAt")
    VALUES (${parsedQty}, ${user.id}, ${pid}, ${now}, ${now})
  `;
  const [hydrated] = await fetchHydratedCart(sql, user.id, pid);
  return c.json(hydrated, 201);
});

app.post('/cartItems/merge', verifyJWT, async (c) => {
  const sql = getSql(c);
  const user = c.get('user');
  const body = (await c.req.json()) || {};
  const items = Array.isArray(body.items) ? body.items : [];
  const now = new Date().toISOString();

  for (const raw of items) {
    const pid = parseInt(raw?.productId, 10);
    const qty = parseInt(raw?.quantity, 10);
    if (!pid || Number.isNaN(pid) || !qty || qty <= 0) continue;

    const prod = await sql`SELECT id FROM "products" WHERE id = ${pid}`;
    if (!prod.length) continue;

    const existing = await sql`
      SELECT id, quantity FROM "cartItems" WHERE "userId" = ${user.id} AND "productId" = ${pid} LIMIT 1
    `;
    if (existing.length) {
      const nextQty = (Number(existing[0].quantity) || 0) + qty;
      await sql`
        UPDATE "cartItems" SET quantity = ${nextQty}, "updatedAt" = ${now} WHERE id = ${existing[0].id}
      `;
    } else {
      await sql`
        INSERT INTO "cartItems" (quantity, "userId", "productId", "createdAt", "updatedAt")
        VALUES (${qty}, ${user.id}, ${pid}, ${now}, ${now})
      `;
    }
  }

  const updatedCart = await fetchHydratedCart(sql, user.id);
  return c.json(updatedCart, 200);
});

app.get('/cartItems/:id', verifyJWT, async (c) => {
  const sql = getSql(c);
  const user = c.get('user');
  const id = parseInt(c.req.param('id'), 10);
  const rows = await sql`SELECT * FROM "cartItems" WHERE id = ${id} AND "userId" = ${user.id}`;
  if (!rows.length) return c.body(null, 404);
  const [hydrated] = await fetchHydratedCart(sql, user.id, rows[0].productId);
  return c.json(hydrated);
});

app.put('/cartItems/:id', verifyJWT, async (c) => {
  const sql = getSql(c);
  const user = c.get('user');
  const id = parseInt(c.req.param('id'), 10);
  const body = (await c.req.json()) || {};
  const parsedQty = parseInt(body.quantity, 10);

  if (Number.isNaN(parsedQty)) {
    return c.json({ message: 'Cantidad inválida' }, 400);
  }

  if (parsedQty <= 0) {
    const deleted = await sql`DELETE FROM "cartItems" WHERE id = ${id} AND "userId" = ${user.id} RETURNING id`;
    if (!deleted.length) return c.body(null, 404);
    return c.body(null, 204);
  }

  const updated = await sql`
    UPDATE "cartItems"
    SET quantity = ${parsedQty}, "updatedAt" = ${new Date().toISOString()}
    WHERE id = ${id} AND "userId" = ${user.id}
    RETURNING "productId"
  `;
  if (!updated.length) return c.body(null, 404);
  const [hydrated] = await fetchHydratedCart(sql, user.id, updated[0].productId);
  return c.json(hydrated);
});

app.delete('/cartItems/:id', verifyJWT, async (c) => {
  const sql = getSql(c);
  const user = c.get('user');
  const id = parseInt(c.req.param('id'), 10);
  const deleted = await sql`DELETE FROM "cartItems" WHERE id = ${id} AND "userId" = ${user.id} RETURNING id`;
  if (!deleted.length) return c.body(null, 404);
  return c.body(null, 204);
});

// ---------------------------------------------------------------------------
// Payment Methods Catalog (Perú)
// ---------------------------------------------------------------------------
const PAYMENT_METHODS = [
  {
    id: 'Yape',
    name: 'Yape',
    type: 'wallet',
    description: 'Pago instantáneo escaneando QR o al número Yape',
    accountLabel: 'Yape Perú',
    accountValue: '+51 900 001 090',
    requiresReference: true,
    instantConfirmation: false,
    enabled: true,
  },
  {
    id: 'Plin',
    name: 'Plin',
    type: 'wallet',
    description: 'Transferencia rápida sin comisiones (BBVA, Interbank, Scotiabank)',
    accountLabel: 'Plin Interoperable',
    accountValue: '+51 900 001 090',
    requiresReference: true,
    instantConfirmation: false,
    enabled: true,
  },
  {
    id: 'Transferencia',
    name: 'Transferencia Bancaria',
    type: 'bank',
    description: 'Depósito o transferencia BCP / CCI interbancario',
    accountLabel: 'BCP Soles / CCI',
    accountValue: '123-4567890-0-12 · CCI 00212345678901234567',
    requiresReference: true,
    instantConfirmation: false,
    enabled: true,
  },
  {
    id: 'Tarjeta',
    name: 'Tarjeta (Visa / Mastercard)',
    type: 'card',
    description: 'Débito o crédito con protección antifraude (Culqi / Mercado Pago)',
    accountLabel: 'Pasarela Segura',
    accountValue: 'Visa · Mastercard · Amex',
    requiresReference: false,
    instantConfirmation: true,
    enabled: true,
  },
  {
    id: 'Contra Entrega',
    name: 'Pago Contra Entrega',
    type: 'cod',
    description: 'Paga en efectivo o Yape al recibir tu pedido en puerta',
    accountLabel: 'Al recibir',
    accountValue: 'Efectivo o Yape en entrega',
    requiresReference: false,
    instantConfirmation: false,
    enabled: true,
  },
];

app.get('/payments/methods', (c) => c.json(PAYMENT_METHODS));

// ---------------------------------------------------------------------------
// PurchaseItems, /purchases alias & /tracking/:orderCode
// ---------------------------------------------------------------------------
const generateOrderCode = () => {
  const now = new Date();
  const ymd = `${now.getUTCFullYear()}${String(now.getUTCMonth() + 1).padStart(2, '0')}${String(now.getUTCDate()).padStart(2, '0')}`;
  const rand = Math.floor(1000 + Math.random() * 9000);
  return `ORD-${ymd}-${rand}`;
};

const hydratePurchaseRows = async (sql, rows) => {
  if (!rows.length) return [];
  const productIds = [...new Set(rows.map((r) => r.productId).filter(Boolean))];
  const userIds = [...new Set(rows.map((r) => r.userId).filter(Boolean))];

  const [prodRows, userRows] = await Promise.all([
    productIds.length
      ? sql`SELECT * FROM "products" WHERE id = ANY(${productIds})`
      : Promise.resolve([]),
    userIds.length
      ? sql`SELECT id, "firstName", "lastName", email, role FROM "users" WHERE id = ANY(${userIds})`
      : Promise.resolve([]),
  ]);

  const hydratedProducts = await hydrateProducts(sql, prodRows);
  const prodMap = new Map(hydratedProducts.map((p) => [p.id, p]));
  const userMap = new Map(userRows.map((u) => [u.id, u]));

  return rows.map((r) => ({
    ...r,
    orderCode: r.orderCode || `ORD-${String(r.id).padStart(6, '0')}`,
    quantity: Number(r.quantity),
    totalPrice: Number(r.totalPrice),
    deliveryStage: Number(r.deliveryStage) || 1,
    paymentMethod: r.paymentMethod || 'Yape',
    paymentStatus: r.paymentStatus || 'pending_verification',
    paymentReference: r.paymentReference || null,
    shippingAddress: r.shippingAddress || null,
    product: prodMap.get(r.productId) || null,
    user: userMap.get(r.userId) || null,
  }));
};

const getPurchasesHandler = async (c) => {
  const sql = getSql(c);
  const user = c.get('user');
  const isStaff = ['admin', 'seller', 'warehouse'].includes(user.role);
  const canViewAll = isStaff && c.req.query('all') === 'true';
  const orderCodeParam = c.req.query('orderCode');

  let rows;
  if (orderCodeParam) {
    rows = isStaff
      ? await sql`SELECT * FROM "purchaseItems" WHERE "orderCode" = ${orderCodeParam} ORDER BY "createdAt" DESC`
      : await sql`SELECT * FROM "purchaseItems" WHERE "orderCode" = ${orderCodeParam} AND "userId" = ${user.id} ORDER BY "createdAt" DESC`;
  } else if (canViewAll) {
    rows = await sql`SELECT * FROM "purchaseItems" ORDER BY "createdAt" DESC`;
  } else {
    rows = await sql`SELECT * FROM "purchaseItems" WHERE "userId" = ${user.id} ORDER BY "createdAt" DESC`;
  }

  return c.json(await hydratePurchaseRows(sql, rows));
};

const createPurchasesHandler = async (c) => {
  const sql = getSql(c);
  const user = c.get('user');
  let body = {};
  try {
    body = await c.req.json();
  } catch {
    body = {};
  }

  const directItems = Array.isArray(body?.items) ? body.items : null;
  const now = new Date().toISOString();
  const paymentMethod = String(body?.paymentMethod || (directItems ? 'Efectivo' : 'Yape')).slice(0, 40);
  const paymentReference = body?.paymentReference ? String(body.paymentReference).trim().slice(0, 120) : null;
  const shippingAddress = body?.shippingAddress ? String(body.shippingAddress).trim() : null;
  const orderCode = body?.folio ? String(body.folio).trim().slice(0, 64) : generateOrderCode();

  // Flujo POS / Dashboard
  if (directItems && directItems.length > 0) {
    const created = [];
    for (const raw of directItems) {
      const pid = parseInt(raw.productId, 10);
      const qty = Math.max(1, parseInt(raw.quantity, 10) || 1);
      if (!pid || Number.isNaN(pid)) continue;
      const prodRows = await sql`SELECT id, price, stock FROM "products" WHERE id = ${pid}`;
      if (!prodRows.length) continue;
      const prod = prodRows[0];
      const unitPrice = raw.price !== undefined ? Number(raw.price) : Number(prod.price);
      const totalPrice = qty * unitPrice;

      const inserted = await sql`
        INSERT INTO "purchaseItems" (
          quantity, "totalPrice", status, "orderCode", "paymentMethod",
          "paymentReference", "paymentStatus", "shippingAddress", "deliveryStage",
          "userId", "productId", "createdAt", "updatedAt"
        )
        VALUES (
          ${qty}, ${totalPrice}, 'completed', ${orderCode}, ${paymentMethod},
          ${paymentReference}, 'paid', ${shippingAddress || 'Venta en tienda (POS)'}, 5,
          ${user.id}, ${prod.id}, ${now}, ${now}
        )
        RETURNING *
      `;
      created.push(inserted[0]);

      const nextStock = Math.max(0, (Number(prod.stock) || 0) - qty);
      await sql`UPDATE "products" SET stock = ${nextStock}, "updatedAt" = ${now} WHERE id = ${prod.id}`;
    }

    if (!created.length) {
      return c.json({ message: 'No se encontraron productos válidos para la venta' }, 400);
    }
    return c.json(await hydratePurchaseRows(sql, created), 201);
  }

  // Flujo Storefront desde carrito
  const cartItems = await fetchHydratedCart(sql, user.id);
  const validCart = cartItems.filter((item) => item.product);
  if (!validCart.length) {
    return c.json({ message: 'El carrito está vacío' }, 400);
  }

  const isInstant = paymentMethod === 'Tarjeta' || paymentMethod === 'MercadoPago' || paymentMethod === 'Culqi';
  const paymentStatus = isInstant ? 'paid' : 'pending_verification';
  const deliveryStage = isInstant ? 2 : 1;

  const created = [];
  for (const item of validCart) {
    const qty = Math.max(1, Number(item.quantity) || 1);
    const totalPrice = qty * Number(item.product.price);
    const inserted = await sql`
      INSERT INTO "purchaseItems" (
        quantity, "totalPrice", status, "orderCode", "paymentMethod",
        "paymentReference", "paymentStatus", "shippingAddress", "deliveryStage",
        "userId", "productId", "createdAt", "updatedAt"
      )
      VALUES (
        ${qty}, ${totalPrice}, 'pending', ${orderCode}, ${paymentMethod},
        ${paymentReference}, ${paymentStatus}, ${shippingAddress || 'Recojo en tienda / Por coordinar'}, ${deliveryStage},
        ${user.id}, ${item.product.id}, ${now}, ${now}
      )
      RETURNING *
    `;
    created.push(inserted[0]);

    const nextStock = Math.max(0, (Number(item.product.stock) || 0) - qty);
    await sql`UPDATE "products" SET stock = ${nextStock}, "updatedAt" = ${now} WHERE id = ${item.product.id}`;
  }

  await sql`DELETE FROM "cartItems" WHERE "userId" = ${user.id}`;
  return c.json(await hydratePurchaseRows(sql, created), 201);
};

app.get('/purchaseItems', verifyJWT, getPurchasesHandler);
app.post('/purchaseItems', verifyJWT, createPurchasesHandler);
app.get('/purchases', verifyJWT, getPurchasesHandler);
app.post('/purchases', verifyJWT, createPurchasesHandler);

app.get('/tracking/:orderCode', async (c) => {
  const sql = getSql(c);
  const orderCode = decodeURIComponent(c.req.param('orderCode')).trim();
  if (!orderCode) return c.json({ message: 'Código de pedido requerido' }, 400);

  const rows = await sql`
    SELECT * FROM "purchaseItems"
    WHERE UPPER("orderCode") = UPPER(${orderCode})
    ORDER BY id ASC
  `;
  if (!rows.length) {
    return c.json({ message: `No se encontró ningún pedido con el código ${orderCode}` }, 404);
  }

  const hydrated = await hydratePurchaseRows(sql, rows);
  const first = hydrated[0];
  const totalAmount = hydrated.reduce((sum, it) => sum + Number(it.totalPrice || 0), 0);
  const totalItems = hydrated.reduce((sum, it) => sum + Number(it.quantity || 1), 0);
  const customerName = first.user
    ? `${first.user.firstName || ''} ${first.user.lastName || ''}`.trim()
    : 'Cliente';

  return c.json({
    orderCode: first.orderCode,
    status: first.status,
    paymentMethod: first.paymentMethod,
    paymentStatus: first.paymentStatus,
    paymentReference: first.paymentReference,
    shippingAddress: first.shippingAddress,
    deliveryStage: first.deliveryStage,
    createdAt: first.createdAt,
    updatedAt: first.updatedAt,
    customerName,
    totalAmount,
    totalItems,
    items: hydrated.map((it) => ({
      id: it.id,
      quantity: it.quantity,
      totalPrice: it.totalPrice,
      product: it.product,
    })),
  });
});

app.get('/purchaseItems/:id', verifyJWT, async (c) => {
  const sql = getSql(c);
  const user = c.get('user');
  const id = parseInt(c.req.param('id'), 10);
  const isStaff = ['admin', 'seller', 'warehouse'].includes(user.role);
  const rows = isStaff
    ? await sql`SELECT * FROM "purchaseItems" WHERE id = ${id}`
    : await sql`SELECT * FROM "purchaseItems" WHERE id = ${id} AND "userId" = ${user.id}`;
  if (!rows.length) return c.body(null, 404);
  const [hydrated] = await hydratePurchaseRows(sql, rows);
  return c.json(hydrated);
});

app.put('/purchaseItems/:id', verifyJWT, async (c) => {
  const sql = getSql(c);
  const user = c.get('user');
  const id = parseInt(c.req.param('id'), 10);
  const isStaff = ['admin', 'seller', 'warehouse'].includes(user.role);
  const body = (await c.req.json()) || {};

  const existing = isStaff
    ? await sql`SELECT * FROM "purchaseItems" WHERE id = ${id}`
    : await sql`SELECT * FROM "purchaseItems" WHERE id = ${id} AND "userId" = ${user.id}`;
  if (!existing.length) return c.body(null, 404);
  const cur = existing[0];
  const now = new Date().toISOString();

  const nextStatus = body.status !== undefined ? body.status : cur.status;
  const nextPaymentStatus = body.paymentStatus !== undefined ? body.paymentStatus : cur.paymentStatus;
  const nextPaymentRef = body.paymentReference !== undefined ? body.paymentReference : cur.paymentReference;
  const nextStage =
    body.deliveryStage !== undefined
      ? Math.max(1, Math.min(5, parseInt(body.deliveryStage, 10) || 1))
      : cur.deliveryStage;

  // Si applyToOrder es true, actualiza todos los ítems del mismo pedido
  if (body.applyToOrder && cur.orderCode) {
    const rows = await sql`
      UPDATE "purchaseItems"
      SET
        status = ${nextStatus},
        "paymentStatus" = ${nextPaymentStatus},
        "paymentReference" = ${nextPaymentRef},
        "deliveryStage" = ${nextStage},
        "updatedAt" = ${now}
      WHERE "orderCode" = ${cur.orderCode}
      RETURNING *
    `;
    return c.json(await hydratePurchaseRows(sql, rows));
  }

  const rows = await sql`
    UPDATE "purchaseItems"
    SET
      quantity = ${body.quantity !== undefined ? parseInt(body.quantity, 10) : cur.quantity},
      "totalPrice" = ${body.totalPrice !== undefined ? Number(body.totalPrice) : cur.totalPrice},
      status = ${nextStatus},
      "paymentStatus" = ${nextPaymentStatus},
      "paymentReference" = ${nextPaymentRef},
      "deliveryStage" = ${nextStage},
      "updatedAt" = ${now}
    WHERE id = ${id}
    RETURNING *
  `;
  const [hydrated] = await hydratePurchaseRows(sql, rows);
  return c.json(hydrated);
});

app.delete('/purchaseItems/:id', verifyJWT, async (c) => {
  const sql = getSql(c);
  const user = c.get('user');
  const id = parseInt(c.req.param('id'), 10);
  const deleted =
    user.role === 'admin'
      ? await sql`DELETE FROM "purchaseItems" WHERE id = ${id} RETURNING id`
      : await sql`DELETE FROM "purchaseItems" WHERE id = ${id} AND "userId" = ${user.id} RETURNING id`;
  if (!deleted.length) return c.body(null, 404);
  return c.body(null, 204);
});

// ---------------------------------------------------------------------------
// Global error handler
// ---------------------------------------------------------------------------
app.onError((err, c) => {
  console.error('Worker error:', err?.message || err);
  if (err?.code === '23505') {
    return c.json({ message: 'El registro ya existe' }, 409);
  }
  if (err?.code === '23503') {
    return c.json({ message: 'Referencia inválida en base de datos' }, 400);
  }
  return c.json({ message: err?.message || 'Error interno del servidor' }, 500);
});

export default app;
