const express = require('express');
const path = require('path');
const { body, validationResult } = require('express-validator');
const bcrypt = require('bcryptjs');
const pool = require('./db');
const session = require('express-session');

const app = express();
const port = 3000;

// Настройка EJS
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// Статика
app.use(express.static(path.join(__dirname, 'public')));

// Парсинг форм
app.use(express.urlencoded({ extended: true }));

app.use(session({
    secret: 'твой-секретный-ключ-для-сессий', // можешь написать любую строку
    resave: false,
    saveUninitialized: false
}));

app.use((req, res, next) => {
    res.locals.user = req.session.user || null;
    next();
});

// Проверка на администратора
function isAdmin(req, res, next) {
    if (req.session.user && req.session.user.role === 'admin') {
        return next();
    }
    res.status(403).send('Доступ запрещен. Только для администраторов.');
}

// ============ МАРШРУТЫ СТРАНИЦ ============

app.get('/', (req, res) => {
    res.render('index');
});

app.get('/contacts', (req, res) => {
    res.render('contacts');
});

// ============ РЕГИСТРАЦИЯ ============

app.get('/register', (req, res) => {
    res.render('register', { errors: [], old: {} });
});

app.post('/register', [
    body('name')
        .trim()
        .notEmpty().withMessage('Имя обязательно')
        .matches(/^[А-Яа-яЁё\s-]+$/).withMessage('Имя: только кириллица, пробел, тире'),

    body('surname')
        .trim()
        .notEmpty().withMessage('Фамилия обязательна')
        .matches(/^[А-Яа-яЁё\s-]+$/).withMessage('Фамилия: только кириллица, пробел, тире'),

    body('patronymic')
        .optional({ values: 'falsy' })
        .trim()
        .matches(/^[А-Яа-яЁё\s-]*$/).withMessage('Отчество: только кириллица, пробел, тире'),

    body('login')
        .trim()
        .notEmpty().withMessage('Логин обязателен')
        .matches(/^[A-Za-z0-9-]+$/).withMessage('Логин: только латиница, цифры, тире')
        .custom(async (value) => {
            const result = await pool.query('SELECT id FROM users WHERE login = $1', [value]);
            if (result.rows.length > 0) throw new Error('Этот логин уже занят');
            return true;
        }),

    body('email')
        .trim()
        .notEmpty().withMessage('Email обязателен')
        .isEmail().withMessage('Некорректный email')
        .custom(async (value) => {
            const result = await pool.query('SELECT id FROM users WHERE email = $1', [value]);
            if (result.rows.length > 0) throw new Error('Этот email уже зарегистрирован');
            return true;
        }),

    body('password')
        .notEmpty().withMessage('Пароль обязателен')
        .isLength({ min: 6 }).withMessage('Пароль: минимум 6 символов'),

    body('password_repeat')
        .notEmpty().withMessage('Повторите пароль')
        .custom((value, { req }) => {
            if (value !== req.body.password) throw new Error('Пароли не совпадают');
            return true;
        }),

    body('rules')
        .notEmpty().withMessage('Необходимо согласие с правилами')
], async (req, res) => {
    const errors = validationResult(req);

    if (!errors.isEmpty()) {
        return res.render('register', { errors: errors.array(), old: req.body });
    }

    try {
        const hash = await bcrypt.hash(req.body.password, 10);

        await pool.query(
            `INSERT INTO users (first_name, last_name, middle_name, login, email, password_hash, role)
             VALUES ($1, $2, $3, $4, $5, $6, $7)`,
            [
                req.body.name,
                req.body.surname,
                req.body.patronymic || null,
                req.body.login,
                req.body.email,
                hash,
                'customer'
            ]
        );

        res.redirect('/login');
    } catch (err) {
        console.error(err);
        res.render('register', {
            errors: [{ msg: 'Ошибка при сохранении. Попробуйте позже.' }],
            old: req.body
        });
    }
});

// ============ АВТОРИЗАЦИЯ ============

app.get('/login', (req, res) => {
    res.render('login', { errors: [], old: {} });
});

app.post('/login', [
    body('login').trim().notEmpty().withMessage('Введите логин'),
    body('password').notEmpty().withMessage('Введите пароль')
], async (req, res) => {
    const errors = validationResult(req);

    if (!errors.isEmpty()) {
        return res.render('login', { errors: errors.array(), old: req.body });
    }

    try {
        const result = await pool.query('SELECT * FROM users WHERE login = $1', [req.body.login]);

        if (result.rows.length === 0) {
            return res.render('login', {
                errors: [{ msg: 'Неверный логин или пароль' }],
                old: req.body
            });
        }

        const user = result.rows[0];
        const match = await bcrypt.compare(req.body.password, user.password_hash);

        if (!match) {
            return res.render('login', {
                errors: [{ msg: 'Неверный логин или пароль' }],
                old: req.body
            });
        }

        req.session.user = {
            id: user.id,
            name: user.first_name,
            role: user.role
        };

        res.redirect('/');
    } catch (err) {
        console.error(err);
        res.render('login', {
            errors: [{ msg: 'Ошибка сервера. Попробуйте позже.' }],
            old: req.body
        });
    }
});

app.get('/logout', (req, res) => {
    req.session.destroy(() => {
        res.redirect('/');
    });
});

// ============ КОРЗИНА ============

// Добавить товар в корзину
app.post('/cart/add', async (req, res) => {
    if (!req.session.user) return res.redirect('/login');

    const productId = parseInt(req.body.product_id, 10);
    if (isNaN(productId)) return res.redirect('/catalog');

    const result = await pool.query(
        'SELECT id, name, price, stock FROM products WHERE id = $1 AND stock > 0',
        [productId]
    );

    if (result.rows.length === 0) return res.redirect('/catalog');

    const product = result.rows[0];

    if (!req.session.cart) req.session.cart = [];

    const existing = req.session.cart.find(item => item.id === productId);

    if (existing) {
        if (existing.quantity < product.stock) {
            existing.quantity += 1;
        }
    } else {
        req.session.cart.push({
            id: product.id,
            name: product.name,
            price: parseFloat(product.price),
            stock: product.stock,
            quantity: 1
        });
    }

    res.redirect(req.get('referer') || '/catalog');
});

app.post('/cart/increase', (req, res) => {
    const productId = parseInt(req.body.product_id, 10);
    if (!req.session.cart) return res.redirect('/cart');

    const item = req.session.cart.find(i => i.id === productId);
    if (item && item.quantity < item.stock) {
        item.quantity += 1;
    }

    res.redirect('/cart');
});

app.post('/cart/decrease', (req, res) => {
    const productId = parseInt(req.body.product_id, 10);
    if (!req.session.cart) return res.redirect('/cart');

    const index = req.session.cart.findIndex(i => i.id === productId);
    if (index !== -1) {
        req.session.cart[index].quantity -= 1;
        if (req.session.cart[index].quantity <= 0) {
            req.session.cart.splice(index, 1);
        }
    }

    res.redirect('/cart');
});

app.get('/cart', (req, res) => {
    if (!req.session.user) return res.redirect('/login');

    const cart = req.session.cart || [];
    const total = cart.reduce((sum, item) => sum + item.price * item.quantity, 0);

    res.render('cart', {
        cart,
        total,
        errors: [],
        old: {}
    });
});

app.post('/cart/checkout', async (req, res) => {
    if (!req.session.user) return res.redirect('/login');

    const cart = req.session.cart || [];
    if (cart.length === 0) return res.redirect('/cart');

    const total = cart.reduce((sum, item) => sum + item.price * item.quantity, 0);

    const userResult = await pool.query(
        'SELECT password_hash FROM users WHERE id = $1',
        [req.session.user.id]
    );

    if (userResult.rows.length === 0) return res.redirect('/login');

    const match = await bcrypt.compare(req.body.password, userResult.rows[0].password_hash);

    if (!match) {
        return res.render('cart', {
            cart,
            total,
            errors: [{ msg: 'Неверный пароль' }],
            old: {}
        });
    }

    const client = await pool.connect();

    try {
        await client.query('BEGIN');

        const orderResult = await client.query(
            `INSERT INTO orders (user_id, status, total_price, created_at, updated_at)
             VALUES ($1, 'new', $2, NOW(), NOW())
             RETURNING id`,
            [req.session.user.id, total]
        );

        const orderId = orderResult.rows[0].id;

        for (const item of cart) {
            await client.query(
                `INSERT INTO order_items (order_id, product_id, quantity, price_at_purchase)
                 VALUES ($1, $2, $3, $4)`,
                [orderId, item.id, item.quantity, item.price]
            );

            await client.query(
                'UPDATE products SET stock = stock - $1 WHERE id = $2',
                [item.quantity, item.id]
            );
        }

        await client.query('COMMIT');

        req.session.cart = [];

        res.redirect('/');
    } catch (err) {
        await client.query('ROLLBACK');
        console.error(err);
        res.render('cart', {
            cart,
            total,
            errors: [{ msg: 'Ошибка при оформлении заказа' }],
            old: {}
        });
    } finally {
        client.release();
    }
});

// ============ ЗАПУСК ============

pool.query('SELECT NOW()')
    .then(() => {
        console.log('Подключение к PostgreSQL успешно');
        app.listen(port, () => {
            console.log(`Сервер запущен: http://localhost:${port}`);
        });
    })
    .catch(err => {
        console.error('Ошибка подключения к БД:', err);
    });

app.get('/catalog', async (req, res) => {
    try {
        const categoriesResult = await pool.query('SELECT id, name FROM categories ORDER BY name');
        const categories = categoriesResult.rows;

        // Белый список сортировок
        const sortMap = {
            'new': 'p.id DESC',
            'popular': 'total_sold DESC',
            'name': 'p.name ASC',
            'price_asc': 'p.price ASC',
            'price_desc': 'p.price DESC'
        };
        const sortParam = req.query.sort || 'new';
        const orderBy = sortMap[sortParam] || sortMap['new'];

        // Фильтр по категории
        let categoryFilter = '';
        const params = [];
        if (req.query.category) {
            const catId = parseInt(req.query.category, 10);
            if (!isNaN(catId)) {
                params.push(catId);
                categoryFilter = ` AND p.category_id = $${params.length}`;
            }
        }

        // Запрос с подсчётом продаж
        const query = `
            SELECT p.id, p.name, p.price, p.image_url,
                   COALESCE(SUM(oi.quantity), 0) AS total_sold
            FROM products p
            LEFT JOIN order_items oi ON oi.product_id = p.id
            WHERE p.stock > 0 ${categoryFilter}
            GROUP BY p.id
            ORDER BY ${orderBy}
        `;

        const productsResult = await pool.query(query, params);
        const products = productsResult.rows;

        res.render('catalog', {
            categories,
            products,
            currentSort: sortParam,
            currentCategory: req.query.category || ''
        });
    } catch (err) {
        console.error(err);
        res.status(500).send('Ошибка загрузки каталога');
    }
});

app.get('/product/:id', async (req, res) => {
    try {
        const productId = parseInt(req.params.id, 10);
        if (isNaN(productId)) {
            return res.status(404).send('Товар не найден');
        }

        const result = await pool.query(
            'SELECT * FROM products WHERE id = $1 AND stock > 0',
            [productId]
        );

        if (result.rows.length === 0) {
            return res.status(404).send('Товар не найден или отсутствует в наличии');
        }

        res.render('product', { product: result.rows[0] });
    } catch (err) {
        console.error(err);
        res.status(500).send('Ошибка загрузки товара');
    }
});

// ============ ЛИЧНЫЙ КАБИНЕТ ============

app.get('/profile', async (req, res) => {
    if (!req.session.user) return res.redirect('/login');

    try {
        const query = `
            SELECT o.id, o.status, o.total_price, o.created_at, o.cancel_reason,
                   COALESCE(SUM(oi.quantity), 0) AS total_items,
                   STRING_AGG(p.name, ', ') AS product_names
            FROM orders o
            JOIN order_items oi ON o.id = oi.order_id
            JOIN products p ON oi.product_id = p.id
            WHERE o.user_id = $1
            GROUP BY o.id, o.cancel_reason
            ORDER BY o.created_at DESC
        `;
        const result = await pool.query(query, [req.session.user.id]);
        const orders = result.rows;

        res.render('profile', { 
            orders, 
            errors: [], 
            success: req.query.success || null 
        });
    } catch (err) {
        console.error(err);
        res.status(500).send('Ошибка загрузки профиля');
    }
});

app.post('/profile/order/:id/delete', async (req, res) => {
    if (!req.session.user) return res.redirect('/login');
    
    const orderId = parseInt(req.params.id, 10);
    if (isNaN(orderId)) return res.redirect('/profile');

    const client = await pool.connect();

    try {
        await client.query('BEGIN');

        const orderCheck = await client.query(
            'SELECT id FROM orders WHERE id = $1 AND user_id = $2 AND status = $3',
            [orderId, req.session.user.id, 'new']
        );

        if (orderCheck.rows.length === 0) {
            await client.query('ROLLBACK');
            return res.redirect('/profile'); 
        }

        const items = await client.query(
            'SELECT product_id, quantity FROM order_items WHERE order_id = $1',
            [orderId]
        );

        for (const item of items.rows) {
            await client.query(
                'UPDATE products SET stock = stock + $1 WHERE id = $2',
                [item.quantity, item.product_id]
            );
        }

        await client.query('DELETE FROM order_items WHERE order_id = $1', [orderId]);
        await client.query('DELETE FROM orders WHERE id = $1', [orderId]);

        await client.query('COMMIT');
        res.redirect('/profile?success=deleted');
    } catch (err) {
        await client.query('ROLLBACK');
        console.error(err);
        res.redirect('/profile'); 
    } finally {
        client.release();
    }
});

// ============ АДМИН-ПАНЕЛЬ ============

app.get('/admin/orders', isAdmin, async (req, res) => {
    try {
        const statusFilter = req.query.status || 'all'; // По умолчанию все
        let query = `
            SELECT o.id, o.status, o.total_price, o.created_at, o.cancel_reason,
                   u.last_name, u.first_name, u.middle_name,
                   COALESCE(SUM(oi.quantity), 0) AS total_items
            FROM orders o
            JOIN users u ON o.user_id = u.id
            LEFT JOIN order_items oi ON o.id = oi.order_id
        `;
        const params = [];

        if (statusFilter !== 'all') {
            query += ` WHERE o.status = $1`;
            params.push(statusFilter);
        }

        query += ` GROUP BY o.id, u.id ORDER BY o.created_at DESC`;

        const result = await pool.query(query, params);
        const orders = result.rows;

        res.render('admin/orders', { 
            orders, 
            currentStatus: statusFilter,
            user: req.session.user 
        });
    } catch (err) {
        console.error(err);
        res.status(500).send('Ошибка загрузки заказов');
    }
});

// Подтверждение заказа
app.post('/admin/orders/:id/confirm', isAdmin, async (req, res) => {
    const orderId = parseInt(req.params.id, 10);
    try {
        await pool.query(
            "UPDATE orders SET status = 'confirmed', updated_at = NOW() WHERE id = $1 AND status = 'new'",
            [orderId]
        );
        res.redirect('/admin/orders');
    } catch (err) {
        console.error(err);
        res.redirect('/admin/orders');
    }
});

// Отмена заказа
app.post('/admin/orders/:id/cancel', isAdmin, async (req, res) => {
    const orderId = parseInt(req.params.id, 10);
    const reason = req.body.cancel_reason;

    const client = await pool.connect();
    try {
        await client.query('BEGIN');

        // Меняем статус только если заказ новый
        const result = await client.query(
            "UPDATE orders SET status = 'cancelled', cancel_reason = $1, updated_at = NOW() WHERE id = $2 AND status = 'new' RETURNING id",
            [reason, orderId]
        );

        if (result.rowCount === 0) {
            await client.query('ROLLBACK');
            return res.redirect('/admin/orders');
        }

        // Возвращаем товары на склад
        const items = await client.query('SELECT product_id, quantity FROM order_items WHERE order_id = $1', [orderId]);
        for (const item of items.rows) {
            await client.query('UPDATE products SET stock = stock + $1 WHERE id = $2', [item.quantity, item.product_id]);
        }

        await client.query('COMMIT');
        res.redirect('/admin/orders');
    } catch (err) {
        await client.query('ROLLBACK');
        console.error(err);
        res.redirect('/admin/orders');
    } finally {
        client.release();
    }
});





// --- Управление категориями ---

app.get('/admin/categories', isAdmin, async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM categories ORDER BY id');
        res.render('admin/categories', { 
            categories: result.rows, 
            user: req.session.user,
            error: req.query.error || null 
        });
    } catch (err) {
        console.error(err);
        res.status(500).send('Ошибка загрузки категорий');
    }
});

app.post('/admin/categories/add', isAdmin, async (req, res) => {
    const { name } = req.body;
    try {
        await pool.query('INSERT INTO categories (name) VALUES ($1)', [name]);
        res.redirect('/admin/categories');
    } catch (err) {
        console.error(err);
        // Если название не уникально или другая ошибка
        res.redirect('/admin/categories?error=exists'); 
    }
});

app.post('/admin/categories/:id/delete', isAdmin, async (req, res) => {
    const categoryId = parseInt(req.params.id, 10);
    try {
        // Проверяем, есть ли товары в этой категории
        const check = await pool.query('SELECT id FROM products WHERE category_id = $1 LIMIT 1', [categoryId]);
        if (check.rows.length > 0) {
            return res.redirect('/admin/categories?error=has_products');
        }
        
        await pool.query('DELETE FROM categories WHERE id = $1', [categoryId]);
        res.redirect('/admin/categories');
    } catch (err) {
        console.error(err);
        res.redirect('/admin/categories?error=unknown');
    }
});
// --- Управление товарами ---

// Список товаров
app.get('/admin/products', isAdmin, async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT p.*, c.name AS category_name 
            FROM products p
            LEFT JOIN categories c ON p.category_id = c.id
            ORDER BY p.id DESC
        `);
        res.render('admin/products', { 
            products: result.rows, 
            user: req.session.user,
            error: req.query.error || null
        });
    } catch (err) {
        console.error(err);
        res.status(500).send('Ошибка загрузки товаров');
    }
});

// Форма добавления товара
app.get('/admin/products/add', isAdmin, async (req, res) => {
    const categories = await pool.query('SELECT id, name FROM categories ORDER BY name');
    res.render('admin/product-form', { 
        product: null, 
        categories: categories.rows, 
        user: req.session.user,
        action: '/admin/products/add' 
    });
});

// Обработка добавления
app.post('/admin/products/add', isAdmin, async (req, res) => {
    const { name, category_id, price, description, image_url, stock } = req.body;
    try {
        await pool.query(
            `INSERT INTO products (name, category_id, price, description, image_url, stock) 
             VALUES ($1, $2, $3, $4, $5, $6)`,
            [name, category_id, price, description, image_url, stock]
        );
        res.redirect('/admin/products');
    } catch (err) {
        console.error(err);
        res.status(500).send('Ошибка добавления товара');
    }
});

// Форма редактирования
app.get('/admin/products/:id/edit', isAdmin, async (req, res) => {
    const productId = parseInt(req.params.id, 10);
    const [productRes, categoriesRes] = await Promise.all([
        pool.query('SELECT * FROM products WHERE id = $1', [productId]),
        pool.query('SELECT id, name FROM categories ORDER BY name')
    ]);

    if (productRes.rows.length === 0) return res.redirect('/admin/products');

    res.render('admin/product-form', { 
        product: productRes.rows[0], 
        categories: categoriesRes.rows,
        user: req.session.user,
        action: `/admin/products/${productId}/edit`
    });
});

// Обработка редактирования
app.post('/admin/products/:id/edit', isAdmin, async (req, res) => {
    const productId = parseInt(req.params.id, 10);
    const { name, category_id, price, description, image_url, stock } = req.body;
    try {
        await pool.query(
            `UPDATE products 
             SET name = $1, category_id = $2, price = $3, description = $4, image_url = $5, stock = $6 
             WHERE id = $7`,
            [name, category_id, price, description, image_url, stock, productId]
        );
        res.redirect('/admin/products');
    } catch (err) {
        console.error(err);
        res.status(500).send('Ошибка обновления товара');
    }
});

// Удаление товара
app.post('/admin/products/:id/delete', isAdmin, async (req, res) => {
    const productId = parseInt(req.params.id, 10);
    try {
        // Удаляем товар (если он есть в заказах, БД может выдать ошибку из-за внешнего ключа)
        await pool.query('DELETE FROM products WHERE id = $1', [productId]);
        res.redirect('/admin/products');
    } catch (err) {
        console.error(err);
        // Если товар уже куплен, мы не можем его удалить физически
        res.redirect('/admin/products?error=in_orders');
    }
});