const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();
app.use(express.json());

// ========== Data Storage (JSON files ki tarah arrays) ==========
let users = [];
let products = [];
let carts = [];
let orders = [];
let nextUserId = 1;
let nextProductId = 1;
let nextCartId = 1;
let nextOrderId = 1;

const SECRET = 'mysecretkey';

// ========== Helper Functions ==========
function auth(req, res, next) {
    const token = req.header('Authorization')?.replace('Bearer ', '');
    if (!token) return res.status(401).json({ message: 'No token' });
    try {
        const decoded = jwt.verify(token, SECRET);
        req.userId = decoded.userId;
        next();
    } catch (err) {
        res.status(401).json({ message: 'Invalid token' });
    }
}

function isAdmin(req, res, next) {
    const user = users.find(u => u.id === req.userId);
    if (!user || user.role !== 'admin') {
        return res.status(403).json({ message: 'Admin access required' });
    }
    next();
}

// ========== Auth Routes ==========
app.post('/api/auth/register', async (req, res) => {
    const { email, password, role } = req.body;
    if (users.find(u => u.email === email)) {
        return res.status(400).json({ message: 'User exists' });
    }
    const hashed = await bcrypt.hash(password, 10);
    const user = {
        id: nextUserId++,
        email,
        password: hashed,
        role: role || 'user'
    };
    users.push(user);
    const token = jwt.sign({ userId: user.id }, SECRET);
    res.json({ token, user: { id: user.id, email, role: user.role } });
});

app.post('/api/auth/login', async (req, res) => {
    const { email, password } = req.body;
    const user = users.find(u => u.email === email);
    if (!user) return res.status(400).json({ message: 'Invalid credentials' });
    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(400).json({ message: 'Invalid credentials' });
    const token = jwt.sign({ userId: user.id }, SECRET);
    res.json({ token, user: { id: user.id, email, role: user.role } });
});

// ========== Product Routes (Admin only) ==========
app.post('/api/products', auth, isAdmin, (req, res) => {
    const { name, price, description, stock } = req.body;
    const product = {
        id: nextProductId++,
        name,
        price,
        description: description || '',
        stock: stock || 0
    };
    products.push(product);
    res.status(201).json(product);
});

app.get('/api/products', (req, res) => {
    res.json(products);
});

app.get('/api/products/:id', (req, res) => {
    const product = products.find(p => p.id === parseInt(req.params.id));
    if (!product) return res.status(404).json({ message: 'Product not found' });
    res.json(product);
});

app.put('/api/products/:id', auth, isAdmin, (req, res) => {
    const product = products.find(p => p.id === parseInt(req.params.id));
    if (!product) return res.status(404).json({ message: 'Product not found' });
    if (req.body.name) product.name = req.body.name;
    if (req.body.price) product.price = req.body.price;
    if (req.body.description) product.description = req.body.description;
    if (req.body.stock !== undefined) product.stock = req.body.stock;
    res.json(product);
});

app.delete('/api/products/:id', auth, isAdmin, (req, res) => {
    const index = products.findIndex(p => p.id === parseInt(req.params.id));
    if (index === -1) return res.status(404).json({ message: 'Product not found' });
    products.splice(index, 1);
    res.json({ message: 'Product deleted' });
});

// ========== Cart Routes ==========
app.post('/api/cart', auth, (req, res) => {
    const { productId, quantity } = req.body;
    let cart = carts.find(c => c.userId === req.userId);
    if (!cart) {
        cart = { id: nextCartId++, userId: req.userId, items: [] };
        carts.push(cart);
    }
    const existingItem = cart.items.find(i => i.productId === productId);
    if (existingItem) {
        existingItem.quantity += quantity || 1;
    } else {
        cart.items.push({ productId, quantity: quantity || 1 });
    }
    res.json(cart);
});

app.get('/api/cart', auth, (req, res) => {
    const cart = carts.find(c => c.userId === req.userId);
    if (!cart) return res.json({ items: [] });
    // Add product details to cart items
    const cartWithDetails = {
        ...cart,
        items: cart.items.map(item => {
            const product = products.find(p => p.id === item.productId);
            return { ...item, product };
        })
    };
    res.json(cartWithDetails);
});

app.delete('/api/cart/:productId', auth, (req, res) => {
    const cart = carts.find(c => c.userId === req.userId);
    if (!cart) return res.status(404).json({ message: 'Cart not found' });
    const index = cart.items.findIndex(i => i.productId === parseInt(req.params.productId));
    if (index === -1) return res.status(404).json({ message: 'Item not found' });
    cart.items.splice(index, 1);
    res.json(cart);
});

// ========== Order Routes ==========
app.post('/api/orders', auth, (req, res) => {
    const cart = carts.find(c => c.userId === req.userId);
    if (!cart || cart.items.length === 0) {
        return res.status(400).json({ message: 'Cart is empty' });
    }
    let total = 0;
    const orderItems = cart.items.map(item => {
        const product = products.find(p => p.id === item.productId);
        const itemTotal = product.price * item.quantity;
        total += itemTotal;
        return {
            productId: item.productId,
            productName: product.name,
            quantity: item.quantity,
            price: product.price,
            total: itemTotal
        };
    });
    const order = {
        id: nextOrderId++,
        userId: req.userId,
        items: orderItems,
        totalAmount: total,
        status: 'pending',
        createdAt: new Date()
    };
    orders.push(order);
    // Clear cart
    cart.items = [];
    res.status(201).json(order);
});

app.get('/api/orders', auth, (req, res) => {
    const userOrders = orders.filter(o => o.userId === req.userId);
    res.json(userOrders);
});

app.get('/api/orders/:id', auth, (req, res) => {
    const order = orders.find(o => o.id === parseInt(req.params.id) && o.userId === req.userId);
    if (!order) return res.status(404).json({ message: 'Order not found' });
    res.json(order);
});

// ========== Start Server ==========
const PORT = 5000;
app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));