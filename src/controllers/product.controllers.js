const catchError = require('../utils/catchError');
const Product = require('../models/Product');
const Category = require('../models/Category');
const { Op } = require('sequelize');
const Image = require('../models/Image');

const getAll = catchError(async (req, res) => {
    //search queries
    const { categoryId, title, description, offset, perPage } = req.query;
    const where = {};
    if (categoryId) where.categoryId = categoryId;
    if (title) where.title = { [Op.iLike]: `%${title}%` };
    if (description) where.description = { [Op.iLike]: `%${description}%` };

    const queryOptions = {
        include: [Category, Image],
        where
    };
    if (offset !== undefined && !Number.isNaN(parseInt(offset, 10))) {
        queryOptions.offset = parseInt(offset, 10);
    }
    if (perPage !== undefined && !Number.isNaN(parseInt(perPage, 10))) {
        queryOptions.limit = parseInt(perPage, 10);
    }

    const results = await Product.findAll(queryOptions);
    // Contamos el total de productos que cumplen con el filtro
    const total = await Product.count({ where });

    return res.json({ total, results });
});

const unpackSpecs = (body) => {
    const data = { ...body };
    if (data.specs && typeof data.specs === 'object') {
        if (data.specs.dimensions !== undefined) data.dimensions = data.specs.dimensions;
        if (data.specs.brand !== undefined) data.brand = data.specs.brand;
        if (data.specs.color !== undefined) data.color = data.specs.color;
        if (data.specs.material !== undefined) data.material = data.specs.material;
        delete data.specs;
    }
    return data;
};

const create = catchError(async (req, res) => {
    const result = await Product.create(unpackSpecs(req.body));
    return res.status(201).json(result);
});

const getOne = catchError(async (req, res) => {
    const { id } = req.params;
    const result = await Product.findByPk(id, { include: [Category, Image] });
    if (!result) return res.sendStatus(404);
    return res.json(result);
});

const remove = catchError(async (req, res) => {
    const { id } = req.params;
    await Product.destroy({ where: { id } });
    return res.sendStatus(204);
});

const update = catchError(async (req, res) => {
    const { id } = req.params;
    const result = await Product.update(
        unpackSpecs(req.body),
        { where: { id }, returning: true }
    );
    if (result[0] === 0) return res.sendStatus(404);
    return res.json(result[1][0]);
});

module.exports = {
    getAll,
    create,
    getOne,
    remove,
    update
}