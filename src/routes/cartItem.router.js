const { getAll, create, merge, getOne, remove, update } = require('../controllers/cartItem.controllers');
const express = require('express');
const verifyJWT = require('../utils/verifyJWT');

const cartItemRouter = express.Router();

cartItemRouter.route('/cartItems')
    .get(verifyJWT, getAll)
    .post(verifyJWT, create);

cartItemRouter.route('/cartItems/merge')
    .post(verifyJWT, merge);

cartItemRouter.route('/cartItems/:id')
    .get(verifyJWT, getOne)
    .delete(verifyJWT, remove)
    .put(verifyJWT, update);

module.exports = cartItemRouter;