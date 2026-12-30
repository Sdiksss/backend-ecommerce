const { DataTypes } = require('sequelize');
const sequelize = require('../utils/connection');

const User = sequelize.define('user', {
    firstName: {
        type: DataTypes.STRING,
        allowNull: false
    },
    lastName: {
        type: DataTypes.STRING,
        allowNull: false,
        defaultValue: ''
    },
    email: {
        type: DataTypes.STRING,
        allowNull: false,
        unique: true,
        validate: {
            isEmail: { msg: "El correo electrónico no es válido"}
        }
    },
    password: {
        type: DataTypes.STRING,
        allowNull: true
    },
    gender: {
        type: DataTypes.ENUM('MALE', 'FEMALE', 'OTHER'),
        allowNull: false,
        defaultValue: 'OTHER'
    },
    role: {
        type: DataTypes.ENUM('admin', 'seller', 'warehouse', 'user'),
        allowNull: false,
        defaultValue: 'user'
    },
    authProvider: {
        type: DataTypes.ENUM('local', 'google', 'github'),
        allowNull: false,
        defaultValue: 'local'
    },
    providerId: {
        type: DataTypes.STRING,
        allowNull: true
    },
    avatar: {
        type: DataTypes.STRING,
        allowNull: true
    }
    //categoryId
});

User.prototype.toJSON = function () {
    const values = Object.assign({}, this.get());
    delete values.password;
    return values;
}

module.exports = User;