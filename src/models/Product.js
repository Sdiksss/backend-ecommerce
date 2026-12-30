const { DataTypes } = require('sequelize');
const sequelize = require('../utils/connection');

const Product = sequelize.define('product', {
    title: {
        type: DataTypes.STRING,
        allowNull: false
    },
    price: {
        type: DataTypes.FLOAT,
        allowNull: false
    },
    stock: {
        type: DataTypes.INTEGER,
        allowNull: false
    },
    description: {
        type: DataTypes.TEXT, // Usamos TEXT por si la descripción es muy larga
        allowNull: false
    },
    barcode: {
        type: DataTypes.STRING(64),
        allowNull: true,
        unique: true
    },
    // Estas son las columnas físicas que Google indexará rápido
    dimensions: {
        type: DataTypes.STRING,
        allowNull: true
    },
    brand: {
        type: DataTypes.STRING,
        allowNull: true
    },
    color: {
        type: DataTypes.STRING,
        allowNull: true
    },
    material: {
        type: DataTypes.STRING,
        allowNull: true
    },
    //virtual camp

    specs: {
        type: DataTypes.VIRTUAL,
        get() {
            return {
                dimensions: this.dimensions,
                brand: this.brand,
                color: this.color,
                material: this.material,
                description: this.description // Opcional: incluirla aquí también
            };
        }
    }
});
    // Configuración para que el objeto 'specs' se incluya en el JSON de respuesta
    // 🔥 Sobrescribir toJSON correctamente en Sequelize
    Product.prototype.toJSON = function () {
    const values = { ...this.get() };

    // Crear objeto agrupado
    values.specs = {
        dimensions: values.dimensions,
        brand: values.brand,
        color: values.color,
        material: values.material
    };

    // Eliminar duplicados
    delete values.dimensions;
    delete values.brand;
    delete values.color;
    delete values.material;

    return values;
}

module.exports = Product;