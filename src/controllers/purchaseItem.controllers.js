const catchError = require('../utils/catchError');
const PurchaseItem = require('../models/PurchaseItem');
const CartItem = require('../models/CartItem');
const Product = require('../models/Product');
const Image = require('../models/Image');

const getAll = catchError(async (req, res) => {
  const userId = req.user.id;
  const canViewAll = ['admin', 'seller', 'warehouse'].includes(req.user.role) && req.query.all === 'true';

  const items = await PurchaseItem.findAll({
    where: canViewAll ? {} : { userId },
    include: [{
      model: Product,
      include: Image
    }],
    order: [['createdAt', 'DESC']]
  });

  return res.json(items);
});

const create = catchError(async (req, res) => {
  const userId = req.user.id;
  const directItems = Array.isArray(req.body?.items) ? req.body.items : null;

  // Flujo POS / Dashboard: permite enviar items directamente
  if (directItems && directItems.length > 0) {
    const purchaseItemsData = [];

    for (const raw of directItems) {
      const productId = parseInt(raw.productId, 10);
      const quantity = Math.max(1, parseInt(raw.quantity, 10) || 1);
      const product = await Product.findByPk(productId);
      if (!product) continue;

      const unitPrice = raw.price !== undefined ? Number(raw.price) : Number(product.price);
      purchaseItemsData.push({
        quantity,
        totalPrice: quantity * unitPrice,
        productId: product.id,
        userId,
        status: 'completed'
      });

      if (typeof product.stock === 'number') {
        await product.update({ stock: Math.max(0, product.stock - quantity) });
      }
    }

    if (!purchaseItemsData.length) {
      return res.status(400).json({ message: 'No se encontraron productos válidos para la venta' });
    }

    const purchaseItems = await PurchaseItem.bulkCreate(purchaseItemsData);
    return res.status(201).json(purchaseItems);
  }

  // Flujo Storefront: obtener todos los cartItems del usuario con su producto
  const cartItems = await CartItem.findAll({
    where: { userId },
    include: Product
  });

  const validCartItems = cartItems.filter((item) => item.product);
  if (!validCartItems.length) {
    return res.status(400).json({ message: 'El carrito está vacío' });
  }

  const purchaseItemsData = validCartItems.map((item) => {
    const qty = Math.max(1, parseInt(item.quantity, 10) || 1);
    return {
      quantity: qty,
      totalPrice: qty * Number(item.product.price),
      productId: item.product.id,
      userId,
      status: 'pending'
    };
  });

  const purchaseItems = await PurchaseItem.bulkCreate(purchaseItemsData);

  // Actualizar stock de los productos comprados
  for (const item of validCartItems) {
    const qty = Math.max(1, parseInt(item.quantity, 10) || 1);
    if (typeof item.product.stock === 'number') {
      await item.product.update({ stock: Math.max(0, item.product.stock - qty) });
    }
  }

  // Vaciar el carrito del usuario
  await CartItem.destroy({ where: { userId } });

  return res.status(201).json(purchaseItems);
});

const getOne = catchError(async (req, res) => {
  const { id } = req.params;
  const where = req.user.role === 'admin' ? { id } : { id, userId: req.user.id };

  const item = await PurchaseItem.findOne({
    where,
    include: Product
  });

  if (!item) return res.sendStatus(404);
  return res.json(item);
});

const remove = catchError(async (req, res) => {
  const { id } = req.params;
  const where = req.user.role === 'admin' ? { id } : { id, userId: req.user.id };
  const deleted = await PurchaseItem.destroy({ where });
  if (!deleted) return res.sendStatus(404);
  return res.sendStatus(204);
});

const update = catchError(async (req, res) => {
  const { id } = req.params;
  const where = req.user.role === 'admin' ? { id } : { id, userId: req.user.id };
  const result = await PurchaseItem.update(
    req.body,
    { where, returning: true }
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
};
