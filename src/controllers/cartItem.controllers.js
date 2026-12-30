const catchError = require('../utils/catchError');
const CartItem = require('../models/CartItem');
const Product = require('../models/Product');
const Image = require('../models/Image');

const cartInclude = [{
    model: Product,
    include: [{ model: Image }]
}];

const fetchUserCart = async (userId, productId) => {
    const where = { userId };
    if (productId) where.productId = productId;
    return CartItem.findAll({
        include: cartInclude,
        where,
        order: [['id', 'ASC']]
    });
};

const getAll = catchError(async (req, res) => {
    const { productId } = req.query;
    const results = await fetchUserCart(req.user.id, productId);
    return res.json(results);
});

const create = catchError(async (req, res) => {
    const { productId, quantity = 1, mode = 'increment' } = req.body;
    const userId = req.user.id;
    const parsedQty = Math.max(1, parseInt(quantity, 10) || 1);

    if (!productId) {
        return res.status(400).json({ message: 'productId es requerido' });
    }

    const product = await Product.findByPk(productId);
    if (!product) {
        return res.status(404).json({ message: 'Producto no encontrado' });
    }

    const existingItem = await CartItem.findOne({
        where: { userId, productId }
    });

    if (existingItem) {
        existingItem.quantity =
            mode === 'replace'
                ? parsedQty
                : (parseInt(existingItem.quantity, 10) || 0) + parsedQty;
        await existingItem.save();
        const hydrated = await CartItem.findByPk(existingItem.id, { include: cartInclude });
        return res.status(200).json(hydrated);
    }

    const result = await CartItem.create({
        productId,
        quantity: parsedQty,
        userId
    });
    const hydrated = await CartItem.findByPk(result.id, { include: cartInclude });
    return res.status(201).json(hydrated);
});

const merge = catchError(async (req, res) => {
    const userId = req.user.id;
    const items = Array.isArray(req.body?.items) ? req.body.items : [];

    for (const rawItem of items) {
        const productId = parseInt(rawItem?.productId, 10);
        const qty = parseInt(rawItem?.quantity, 10);
        if (!productId || !qty || qty <= 0) continue;

        const product = await Product.findByPk(productId);
        if (!product) continue;

        const existingItem = await CartItem.findOne({
            where: { userId, productId }
        });

        if (existingItem) {
            existingItem.quantity = (parseInt(existingItem.quantity, 10) || 0) + qty;
            await existingItem.save();
        } else {
            await CartItem.create({
                userId,
                productId,
                quantity: qty
            });
        }
    }

    const updatedCart = await fetchUserCart(userId);
    return res.status(200).json(updatedCart);
});

const getOne = catchError(async (req, res) => {
    const { id } = req.params;
    const result = await CartItem.findOne({
        where: { id, userId: req.user.id },
        include: cartInclude
    });
    if (!result) return res.sendStatus(404);
    return res.json(result);
});

const remove = catchError(async (req, res) => {
    const { id } = req.params;
    const deleted = await CartItem.destroy({
        where: { id, userId: req.user.id }
    });
    if (!deleted) return res.sendStatus(404);
    return res.sendStatus(204);
});

const update = catchError(async (req, res) => {
    const { id } = req.params;
    const parsedQty = parseInt(req.body?.quantity, 10);

    if (Number.isNaN(parsedQty)) {
        return res.status(400).json({ message: 'Cantidad inválida' });
    }

    if (parsedQty <= 0) {
        const deleted = await CartItem.destroy({
            where: { id, userId: req.user.id }
        });
        if (!deleted) return res.sendStatus(404);
        return res.sendStatus(204);
    }

    const item = await CartItem.findOne({
        where: { id, userId: req.user.id }
    });
    if (!item) return res.sendStatus(404);

    item.quantity = parsedQty;
    await item.save();

    const hydrated = await CartItem.findByPk(item.id, { include: cartInclude });
    return res.json(hydrated);
});

module.exports = {
    getAll,
    create,
    merge,
    getOne,
    remove,
    update
};