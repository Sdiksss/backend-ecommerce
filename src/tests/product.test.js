const request = require('supertest')
const app = require('../app')

beforeAll(async () => {
    const res = await request(app).post('/users/login').send({
        email: 'test2@gmail.com',
        password: 'test123'
    })
    token = res.body.token;
})

test('GET  /products', async () => {
    const res = await request(app).get('/products')
    expect(res.body.results).toBeInstanceOf(Array)
    expect(res.status).toBe(200)
})

test('POST /products ', async () => {
    const body = {
        "title": "product.title",
        "price": 99.99,
        "stock": 5,
        "description": "product.description",
        "categoryId": null
    }
    const res = await request(app).post('/products')
        .send(body)
        .set('Authorization', `Bearer ${token}`)
    id = res.body.id;
    expect(res.status).toBe(201)
    expect(res.body.id).toBeDefined()
})

test('DELETE /products/:id', async() => {
    const res = await request(app).delete(`/products/${id}`)
        .set('Authorization', `Bearer ${token}`)
    expect(res.status).toBe(204)
  
})

