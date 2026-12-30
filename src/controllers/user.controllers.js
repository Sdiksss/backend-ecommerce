const catchError = require('../utils/catchError');
const User = require('../models/User');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const signUserToken = (user) => {
    const safeUser = typeof user.toJSON === 'function' ? user.toJSON() : user;
    return jwt.sign(
        { user: safeUser },
        process.env.TOKEN_SECRET || 'default_dev_secret',
        { expiresIn: '7d' }
    );
};

const getAll = catchError(async (req, res) => {
    const results = await User.findAll();
    return res.json(results);
});

const create = catchError(async (req, res) => {
    const { firstName, lastName = '', email, password, gender = 'OTHER', role } = req.body;

    if (!firstName || !email || !password) {
        return res.status(400).json({ message: 'Nombre, correo y contraseña son obligatorios' });
    }

    const normalizedEmail = String(email).trim().toLowerCase();
    const existing = await User.findOne({ where: { email: normalizedEmail } });
    if (existing) {
        return res.status(409).json({ message: 'Este correo electrónico ya está registrado' });
    }

    const encriptedPassword = await bcrypt.hash(password, 10);

    // Solo permitir asignar un rol distinto a 'user' si el solicitante es admin autenticado
    const allowedRoles = ['admin', 'seller', 'warehouse', 'user'];
    const assignedRole =
        req.user?.role === 'admin' && allowedRoles.includes(role) ? role : 'user';

    const result = await User.create({
        firstName: String(firstName).trim(),
        lastName: String(lastName || '').trim(),
        email: normalizedEmail,
        password: encriptedPassword,
        gender: ['MALE', 'FEMALE', 'OTHER'].includes(gender) ? gender : 'OTHER',
        role: assignedRole,
        authProvider: 'local'
    });

    const token = signUserToken(result);
    return res.status(201).json({ ...result.toJSON(), token });
});

const getOne = catchError(async (req, res) => {
    const { id } = req.params;
    const result = await User.findByPk(id);
    if (!result) return res.sendStatus(404);
    return res.json(result);
});

const remove = catchError(async (req, res) => {
    const { id } = req.params;
    if (req.user.role !== 'admin' && Number(req.user.id) !== Number(id)) {
        return res.status(403).json({ message: 'No autorizado' });
    }
    await User.destroy({ where: { id } });
    return res.sendStatus(204);
});

const update = catchError(async (req, res) => {
    const { id } = req.params;
    if (req.user.role !== 'admin' && Number(req.user.id) !== Number(id)) {
        return res.status(403).json({ message: 'No autorizado' });
    }
    const { firstName, lastName, email, gender, role } = req.body;
    const payload = {};
    if (firstName !== undefined) payload.firstName = firstName;
    if (lastName !== undefined) payload.lastName = lastName;
    if (email !== undefined) payload.email = String(email).trim().toLowerCase();
    if (gender !== undefined) payload.gender = gender;
    if (role !== undefined && req.user.role === 'admin') {
        payload.role = role;
    }

    const result = await User.update(payload, { where: { id }, returning: true });
    if (result[0] === 0) return res.sendStatus(404);
    return res.json(result[1][0]);
});

const login = catchError(async (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) {
        return res.status(400).json({ message: 'Correo y contraseña requeridos' });
    }

    const normalizedEmail = String(email).trim().toLowerCase();
    const user = await User.findOne({ where: { email: normalizedEmail } });
    if (!user) {
        return res.status(401).json({ message: 'Credenciales incorrectas' });
    }
    if (!user.password) {
        return res.status(401).json({
            message: `Esta cuenta fue creada con ${user.authProvider}. Inicia sesión con ese proveedor.`
        });
    }

    const isValid = await bcrypt.compare(password, user.password);
    if (!isValid) {
        return res.status(401).json({ message: 'Credenciales incorrectas' });
    }

    const token = signUserToken(user);
    return res.json({ user: user.toJSON(), token });
});

const googleAuth = catchError(async (req, res) => {
    const { credential, accessToken } = req.body;

    if (!credential && !accessToken) {
        return res.status(400).json({ message: 'Se requiere el token de Google' });
    }

    let profile = null;

    if (credential) {
        const googleRes = await fetch(
            `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(credential)}`
        );
        if (!googleRes.ok) {
            return res.status(401).json({ message: 'Token de Google inválido o expirado' });
        }
        const payload = await googleRes.json();

        if (process.env.GOOGLE_CLIENT_ID && payload.aud !== process.env.GOOGLE_CLIENT_ID) {
            return res.status(401).json({ message: 'El token de Google no corresponde a esta aplicación' });
        }

        profile = {
            email: payload.email,
            firstName: payload.given_name || payload.name?.split(' ')[0] || 'Usuario',
            lastName: payload.family_name || payload.name?.split(' ').slice(1).join(' ') || '',
            providerId: payload.sub,
            avatar: payload.picture || null
        };
    } else {
        const userInfoRes = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
            headers: { Authorization: `Bearer ${accessToken}` }
        });
        if (!userInfoRes.ok) {
            return res.status(401).json({ message: 'Access token de Google inválido' });
        }
        const payload = await userInfoRes.json();
        profile = {
            email: payload.email,
            firstName: payload.given_name || payload.name?.split(' ')[0] || 'Usuario',
            lastName: payload.family_name || payload.name?.split(' ').slice(1).join(' ') || '',
            providerId: payload.sub,
            avatar: payload.picture || null
        };
    }

    if (!profile?.email) {
        return res.status(400).json({ message: 'No se pudo obtener el correo de Google' });
    }

    const normalizedEmail = profile.email.trim().toLowerCase();
    let user = await User.findOne({ where: { email: normalizedEmail } });

    if (!user) {
        user = await User.create({
            firstName: profile.firstName,
            lastName: profile.lastName,
            email: normalizedEmail,
            password: null,
            gender: 'OTHER',
            role: 'user',
            authProvider: 'google',
            providerId: profile.providerId,
            avatar: profile.avatar
        });
    } else {
        const updates = {};
        if (!user.providerId && profile.providerId) updates.providerId = profile.providerId;
        if (!user.avatar && profile.avatar) updates.avatar = profile.avatar;
        if (Object.keys(updates).length > 0) {
            await user.update(updates);
        }
    }

    const token = signUserToken(user);
    return res.json({ user: user.toJSON(), token });
});

const githubAuth = catchError(async (req, res) => {
    const { code, redirectUri } = req.body;
    if (!code) {
        return res.status(400).json({ message: 'Se requiere el código de autorización de GitHub' });
    }

    const clientId = process.env.GITHUB_CLIENT_ID;
    const clientSecret = process.env.GITHUB_CLIENT_SECRET;
    if (!clientId || !clientSecret) {
        return res.status(503).json({ message: 'GitHub OAuth no está configurado en el servidor' });
    }

    const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json'
        },
        body: JSON.stringify({
            client_id: clientId,
            client_secret: clientSecret,
            code,
            ...(redirectUri ? { redirect_uri: redirectUri } : {})
        })
    });

    const tokenData = await tokenRes.json();
    if (!tokenData.access_token) {
        return res.status(401).json({ message: 'No se pudo autenticar con GitHub' });
    }

    const headers = {
        Authorization: `Bearer ${tokenData.access_token}`,
        Accept: 'application/vnd.github+json',
        'User-Agent': 'backend-ecommerce'
    };

    const userRes = await fetch('https://api.github.com/user', { headers });
    if (!userRes.ok) {
        return res.status(401).json({ message: 'No se pudo obtener el perfil de GitHub' });
    }
    const ghUser = await userRes.json();

    let email = ghUser.email;
    if (!email) {
        const emailsRes = await fetch('https://api.github.com/user/emails', { headers });
        if (emailsRes.ok) {
            const emails = await emailsRes.json();
            const primary = emails.find((e) => e.primary && e.verified) || emails.find((e) => e.verified) || emails[0];
            email = primary?.email;
        }
    }

    if (!email) {
        return res.status(400).json({ message: 'Tu cuenta de GitHub no tiene un correo verificado visible' });
    }

    const fullName = (ghUser.name || ghUser.login || 'Usuario').trim();
    const [firstName, ...rest] = fullName.split(' ');
    const lastName = rest.join(' ');
    const normalizedEmail = email.trim().toLowerCase();

    let user = await User.findOne({ where: { email: normalizedEmail } });
    if (!user) {
        user = await User.create({
            firstName,
            lastName,
            email: normalizedEmail,
            password: null,
            gender: 'OTHER',
            role: 'user',
            authProvider: 'github',
            providerId: String(ghUser.id),
            avatar: ghUser.avatar_url || null
        });
    } else {
        const updates = {};
        if (!user.providerId) updates.providerId = String(ghUser.id);
        if (!user.avatar && ghUser.avatar_url) updates.avatar = ghUser.avatar_url;
        if (Object.keys(updates).length > 0) {
            await user.update(updates);
        }
    }

    const token = signUserToken(user);
    return res.json({ user: user.toJSON(), token });
});

const me = catchError(async (req, res) => {
    const freshUser = await User.findByPk(req.user.id);
    if (!freshUser) return res.sendStatus(404);
    return res.json(freshUser.toJSON());
});

module.exports = {
    getAll,
    create,
    getOne,
    remove,
    update,
    login,
    googleAuth,
    githubAuth,
    me
};