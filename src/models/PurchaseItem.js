// models/PurchaseItem.js
const { DataTypes } = require('sequelize');
const sequelize = require('../utils/connection');

const PurchaseItem = sequelize.define('purchaseItem', {
    quantity: {
        type: DataTypes.INTEGER,
        allowNull: false
    },
    totalPrice: {
        type: DataTypes.FLOAT,
        allowNull: false
    },
    status: {
        type: DataTypes.ENUM('pending', 'completed', 'cancelled'),
        allowNull: false,
        defaultValue: 'pending'
    },
    orderCode: {
        type: DataTypes.STRING(64),
        allowNull: true
    },
    paymentMethod: {
        type: DataTypes.STRING(40),
        allowNull: false,
        defaultValue: 'Yape'
    },
    paymentReference: {
        type: DataTypes.STRING(120),
        allowNull: true
    },
    paymentStatus: {
        type: DataTypes.STRING(32),
        allowNull: false,
        defaultValue: 'pending_verification'
    },
    shippingAddress: {
        type: DataTypes.TEXT,
        allowNull: true
    },
    deliveryStage: {
        type: DataTypes.INTEGER,
        allowNull: false,
        defaultValue: 1
    },
    orderSource: {
        type: DataTypes.STRING(20),
        allowNull: false,
        defaultValue: 'online'
    },
    sellerName: {
        type: DataTypes.STRING(120),
        allowNull: true
    }
});

module.exports = PurchaseItem;
