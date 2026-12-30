const { DataTypes } = require('sequelize');
const sequelize = require('../utils/connection');

const CartItem = sequelize.define('cartItem', {
    quantity: {
        type: DataTypes.INTEGER,
        allowNull: false,
        defaultValue: 1,
        validate: {
            min: 1
        }
    },
    //userId
    //productId
});

module.exports = CartItem;