// utils/seedAdmin.js
require('dotenv').config();
const sequelize = require('./connection');
const User = require('../models/User');
const bcrypt = require('bcryptjs');

async function seedAdmin() {
  const adminPassword = process.env.ADMIN_PASSWORD;

  // Validación: verifica que la contraseña exista en tu archivo .env
  if (!adminPassword) {
    console.error('❌ Error: La variable ADMIN_PASSWORD no está definida en el archivo .env');
    process.exit(1);
  }

  try {
    await sequelize.authenticate();

    const adminEmail = 'admin@example.com';
    const hashedPassword = await bcrypt.hash(adminPassword, 10);

    const [admin, created] = await User.findOrCreate({
      where: { email: adminEmail },
      defaults: {
        firstName: 'Admin',
        lastName: 'Principal',
        email: adminEmail,
        password: hashedPassword,
        gender: 'OTHER',
        role: 'admin',
      },
    });

    if (created) {
      console.log(`✅ Administrador creado con éxito con el correo: ${adminEmail}`);
    } else {
      console.log(`ℹ️ El administrador (${adminEmail}) ya existe en la base de datos.`);
    }

    process.exit(0);
  } catch (error) {
    console.error('❌ Error ejecutando seed:', error.message);
    process.exit(1);
  }
}

seedAdmin();