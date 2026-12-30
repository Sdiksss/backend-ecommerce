const { getAll, create, getOne, remove, update, login, googleAuth, githubAuth, me } = require('../controllers/user.controllers');
const express = require('express');
const verifyJWT = require('../utils/verifyJWT');
const roleAuth = require('../utils/roleAuth');

const userRouter = express.Router();

userRouter.route('/users')
    .get(verifyJWT, roleAuth('admin'), getAll)
    .post(create);

userRouter.route('/users/admin')
    .post(verifyJWT, roleAuth('admin'), create);

userRouter.route('/users/login')
    .post(login);

userRouter.route('/users/oauth/google')
    .post(googleAuth);

userRouter.route('/users/oauth/github')
    .post(githubAuth);

userRouter.route('/users/me')
    .get(verifyJWT, me);

userRouter.route('/users/:id')
    .get(verifyJWT, getOne)
    .delete(verifyJWT, remove)
    .put(verifyJWT, update);

module.exports = userRouter;