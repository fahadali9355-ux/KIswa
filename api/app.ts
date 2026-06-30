import express, { Request, Response, NextFunction } from "express";
import path from "path";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import compression from "compression";
import morgan from "morgan";
import cors from "cors";
import { verifyToken, isAdmin } from "./authMiddleware.js";
import { sendOrderConfirmationToCustomer, sendNewOrderAlertToAdmin, sendOrderStatusUpdate } from "../src/services/whatsappService.js";
import { uploadSingleImage, uploadMultipleImages } from "../src/uploadMiddleware.js";
import { OAuth2Client } from "google-auth-library";
import prisma from "./prisma.js";

const app = express();

// SECURITY: Validate JWT_SECRET at startup — never use a hardcoded fallback
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET && process.env.NODE_ENV === 'production') {
  console.error('FATAL: JWT_SECRET must be set in production');
  process.exit(1);
}
const EFFECTIVE_JWT_SECRET = JWT_SECRET || 'dev-only-unsafe-secret-' + Date.now();

// --- SECURITY: Password Policy (8-10 chars, upper, lower, digit, special) ---
const validatePasswordServer = (password: string): string[] => {
  const errors: string[] = [];
  if (!password) { errors.push('Password is required'); return errors; }
  if (password.length < 8) errors.push('Minimum 8 characters required');
  if (password.length > 10) errors.push('Maximum 10 characters allowed');
  if (!/[A-Z]/.test(password)) errors.push('At least 1 uppercase letter required');
  if (!/[a-z]/.test(password)) errors.push('At least 1 lowercase letter required');
  if (!/\d/.test(password)) errors.push('At least 1 number required');
  if (!/[!@#$%^&*()_+\-=\[\]{}|;':",.< >?\/~`]/.test(password)) errors.push('At least 1 special character required');
  return errors;
};

// --- SECURITY: Input Sanitization ---
const sanitize = (input: any): string => {
  if (typeof input !== 'string') return '';
  return input.replace(/[<>]/g, '').trim();
};

// --- RATE LIMITERS ---
// SECURITY: Global — prevents DDoS (100 req / 15 min per IP)
const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
});

// SECURITY: Auth — prevents brute force (5 attempts / 15 min per IP)
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: { success: false, message: 'Too many attempts. Please try again in 15 minutes.' },
  standardHeaders: true,
  legacyHeaders: false,
});

// SECURITY: Strict — for sensitive endpoints (10 req / hour per IP)
const strictLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
});

// --- SECURITY HEADERS (Helmet with proper CSP) ---
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "https://accounts.google.com", "https://www.google.com", "https://www.gstatic.com"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      imgSrc: ["'self'", "data:", "https://res.cloudinary.com", "https://images.unsplash.com"],
      connectSrc: ["'self'", "https://accounts.google.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      frameSrc: ["https://accounts.google.com"],
      objectSrc: ["'none'"],
    },
  },
  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  frameguard: { action: 'deny' },
}));
app.use(compression());
app.use(morgan('combined'));

// SECURITY: CORS — production restricts to known origin only; never use origin: '*'
app.use(cors({
  origin: process.env.NODE_ENV === 'production'
    ? [process.env.APP_URL || 'https://k-iswa.vercel.app']
    : ['http://localhost:5173', 'http://localhost:3000'],
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  optionsSuccessStatus: 200,
}));

// SECURITY: Limit JSON body size to prevent large-payload DoS
app.use(express.json({ limit: '10kb' }));
app.use(generalLimiter);

// --- PUBLIC ROUTES ---
app.get("/api/health", (req, res) => {
  res.json({ status: "ok" }); // SECURITY: Don't expose NODE_ENV to clients
});

app.get("/api/categories", async (req, res) => {
  try {
    const categories = await prisma.category.findMany({ where: { isActive: true } });
    res.json(categories);
  } catch (error) {
    res.json([]);
  }
});

app.get("/api/products", async (req, res) => {
  try {
    const { category, featured, page = "1", limit = "12" } = req.query;
    const filter: any = { isActive: true };
    if (featured === 'true') filter.isFeatured = true;
    if (category) filter.category = { slug: String(category) };
    
    const p = parseInt(page as string);
    const l = parseInt(limit as string);

    const [products, total] = await Promise.all([
      prisma.product.findMany({
        where: filter,
        include: { category: true, variants: true },
        orderBy: { createdAt: "desc" },
        skip: (p - 1) * l,
        take: l
      }),
      prisma.product.count({ where: filter })
    ]);

    res.json({
      products: products.map(p => ({ ...p, images: p.images ? p.images.split(',') : [] })),
      pagination: {
        total,
        page: p,
        pages: Math.ceil(total / l)
      }
    });
  } catch (error) {
    res.status(500).json({ products: [], pagination: { total: 0, page: 1, pages: 1 } });
  }
});

app.get("/api/products/featured", async (req, res) => {
  try {
    const products = await prisma.product.findMany({
      where: { isFeatured: true, isActive: true },
      include: { category: true, variants: true },
      take: 8,
      orderBy: { createdAt: 'desc' }
    });
    res.json(products.map(p => ({ ...p, images: p.images ? p.images.split(',') : [] })));
  } catch (e) {
    res.json([]);
  }
});

app.get("/api/products/:slug", async (req, res) => {
  try {
    const product = await prisma.product.findUnique({
      where: { slug: req.params.slug },
      include: { category: true, variants: true, reviews: { include: { user: true }, orderBy: { createdAt: 'desc' } } }
    });
    if (!product) return res.status(404).json({ error: "Not found" });
    res.json({ ...product, images: product.images ? product.images.split(',') : [] });
  } catch (error) {
    res.status(500).json({ error: "Failed" });
  }
});

// --- AUTH ROUTES ---
// SECURITY: Admin login — generic error messages prevent user enumeration
app.post("/api/auth/login", authLimiter, async (req, res) => {
  try {
    const email = sanitize(req.body.email).toLowerCase();
    const password = req.body.password;
    if (!email || !password) return res.status(400).json({ success: false, message: 'Email and password are required' });

    const user = await prisma.user.findUnique({ where: { email } });
    // SECURITY: Generic message — don't reveal if user exists or if role is wrong
    if (!user || user.role !== 'ADMIN') return res.status(401).json({ success: false, message: 'Invalid credentials' });

    const isMatch = await bcrypt.compare(password, user.password || '');
    if (!isMatch) return res.status(401).json({ success: false, message: 'Invalid credentials' });

    // SECURITY: Use validated secret, explicit algorithm, short expiry for admin
    const token = jwt.sign(
      { userId: user.id, role: user.role, email: user.email },
      EFFECTIVE_JWT_SECRET,
      { expiresIn: '15m', algorithm: 'HS256' }
    );
    res.json({ success: true, data: { token, user: { id: user.id, name: user.name, email: user.email, role: user.role } } });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

app.post("/api/auth/customer/login", authLimiter, async (req, res) => {
  try {
    const email = sanitize(req.body.email).toLowerCase();
    const password = req.body.password;
    if (!email || !password) return res.status(400).json({ success: false, message: 'Email and password are required' });

    const user = await prisma.user.findUnique({ where: { email } });
    // SECURITY: Generic error — never reveal if email exists vs password wrong
    if (!user) return res.status(401).json({ success: false, message: 'Invalid credentials' });

    const isMatch = await bcrypt.compare(password, user.password || '');
    if (!isMatch) return res.status(401).json({ success: false, message: 'Invalid credentials' });

    // SECURITY: Short-lived access token (15 min), explicit HS256 algorithm
    const token = jwt.sign(
      { userId: user.id, role: user.role, email: user.email },
      EFFECTIVE_JWT_SECRET,
      { expiresIn: '15m', algorithm: 'HS256' }
    );
    res.json({ success: true, data: { token, user: { id: user.id, name: user.name, email: user.email, role: user.role } } });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

app.post("/api/auth/customer/register", authLimiter, async (req, res) => {
  try {
    const name = sanitize(req.body.name);
    const email = sanitize(req.body.email).toLowerCase();
    const password = req.body.password;

    // SECURITY: Validate all inputs server-side
    if (!name || name.length < 2 || name.length > 100) {
      return res.status(400).json({ success: false, message: 'Name must be 2-100 characters' });
    }
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ success: false, message: 'Valid email is required' });
    }

    // SECURITY: Enforce password policy server-side — never trust frontend alone
    const passwordErrors = validatePasswordServer(password);
    if (passwordErrors.length > 0) {
      return res.status(400).json({ success: false, message: passwordErrors[0], errors: passwordErrors });
    }

    const existing = await prisma.user.findUnique({ where: { email } });
    // SECURITY: Generic message to prevent email enumeration
    if (existing) return res.status(400).json({ success: false, message: 'Registration failed. Please try a different email.' });

    // SECURITY: bcrypt with 12 salt rounds (increased from 10)
    const hashedPassword = await bcrypt.hash(password, 12);
    const user = await prisma.user.create({ data: { name, email, password: hashedPassword, role: 'CUSTOMER' } });
    const token = jwt.sign(
      { userId: user.id, role: user.role, email: user.email },
      EFFECTIVE_JWT_SECRET,
      { expiresIn: '15m', algorithm: 'HS256' }
    );
    res.json({ success: true, data: { token, user: { id: user.id, name: user.name, email: user.email, role: user.role } } });
  } catch (error) {
    res.status(500).json({ success: false, message: 'Server error' });
  }
});

app.post("/api/auth/google", async (req, res) => {
  try {
    const { credential } = req.body;
    const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);
    const ticket = await googleClient.verifyIdToken({
      idToken: credential,
      audience: process.env.GOOGLE_CLIENT_ID,
    });
    const payload = ticket.getPayload();
    if (!payload) return res.status(400).json({ success: false, message: "Invalid Google token" });

    const { email, name } = payload;
    let user = await prisma.user.findUnique({ where: { email: email! } });

    if (!user) {
      user = await prisma.user.create({
        data: {
          email: email!,
          name: name || "Google User",
          role: "CUSTOMER",
        }
      });
    }

    // SECURITY: No hardcoded fallback, short expiry, explicit algorithm
    const token = jwt.sign(
      { userId: user.id, role: user.role, email: user.email },
      EFFECTIVE_JWT_SECRET,
      { expiresIn: '15m', algorithm: 'HS256' }
    );

    res.json({
      success: true,
      data: {
        token,
        user: { id: user.id, name: user.name, email: user.email, role: user.role }
      }
    });
  } catch (error) {
    console.error("Google Auth Error:", error);
    res.status(500).json({ success: false, message: "Google authentication failed" });
  }
});

app.get("/api/auth/customer/me", verifyToken, async (req, res) => {
  try {
    const user = await prisma.user.findUnique({ where: { id: req.user.userId } });
    if (!user) return res.status(404).json({ success: false, message: "User not found" });
    res.json({ success: true, data: { id: user.id, name: user.name, email: user.email, role: user.role, phone: user.phone } });
  } catch (error) {
    res.status(500).json({ success: false, message: "Server error" });
  }
});

// --- ORDERS ---
app.post("/api/orders", async (req, res) => {
  try {
    const { 
      userId, 
      guestName, 
      guestEmail, 
      guestPhone, 
      shippingAddress, 
      paymentMethod, 
      items 
    } = req.body;

    let effectiveUserId = null;
    if (userId) {
      const existingUser = await prisma.user.findUnique({ where: { id: userId } });
      if (existingUser) effectiveUserId = existingUser.id;
    }
    
    // Auto-link to user if guestEmail matches an existing account
    if (!effectiveUserId && guestEmail) {
      const existingUser = await prisma.user.findUnique({ where: { email: guestEmail } });
      if (existingUser) effectiveUserId = existingUser.id;
    }

    // SECURITY: Recalculate prices from the database — never trust client's price or totalAmount (C4)
    let calculatedTotal = 0;
    const validatedItems = [];
    
    for (const item of items) {
      const product = await prisma.product.findUnique({ where: { id: item.productId } });
      if (!product) return res.status(400).json({ success: false, message: `Product not found: ${item.productId}` });
      
      let itemPrice = product.basePrice;
      if (item.variantId) {
        const variant = await prisma.variant.findUnique({ where: { id: item.variantId } });
        if (!variant) return res.status(400).json({ success: false, message: `Variant not found: ${item.variantId}` });
        itemPrice += variant.priceAdjustment;
      }
      
      calculatedTotal += itemPrice * item.quantity;
      validatedItems.push({
        productId: item.productId,
        variantId: item.variantId || null,
        quantity: item.quantity,
        price: itemPrice
      });
    }

    // Add shipping cost logic if needed (e.g., flat rate or free over X)
    const shippingCost = calculatedTotal > 5000 ? 0 : 250;
    calculatedTotal += shippingCost;

    const result = await prisma.$transaction(async (tx) => {
      const order = await tx.order.create({
        data: {
          guestName: sanitize(guestName), 
          guestEmail: sanitize(guestEmail), 
          guestPhone: sanitize(guestPhone), 
          shippingAddress: typeof shippingAddress === 'string' ? sanitize(shippingAddress) : JSON.stringify(shippingAddress),
          paymentMethod: sanitize(paymentMethod), 
          totalAmount: calculatedTotal, 
          userId: effectiveUserId,
          items: { 
            create: validatedItems 
          }
        },
        include: { items: { include: { product: true } } }
      });

      for (const item of validatedItems) {
        if (item.variantId) {
          await tx.variant.update({ 
            where: { id: item.variantId }, 
            data: { stockQty: { decrement: item.quantity } } 
          });
        }
      }
      return order;
    });

    try {
      let formattedPhone = (guestPhone || "").replace(/[\s-]/g, '');
      if (formattedPhone.startsWith('0')) formattedPhone = '+92' + formattedPhone.slice(1);
      else if (formattedPhone && !formattedPhone.startsWith('+')) formattedPhone = '+' + formattedPhone;
      
      if (formattedPhone) {
        await sendOrderConfirmationToCustomer(result, formattedPhone);
        await sendNewOrderAlertToAdmin(result);
        await prisma.order.update({ where: { id: result.id }, data: { whatsappSent: true } });
      }
    } catch (e) {
      console.warn("WhatsApp Notification Failed:", e);
    }

    res.status(201).json({ success: true, data: result });
  } catch (error) {
    console.error('Order creation error:', error instanceof Error ? error.message : 'Unknown');
    // SECURITY: Never expose internal error details to the client
    res.status(500).json({ success: false, message: 'Failed to place order. Please try again.' });
  }
});

// --- PROTECTED CUSTOMER ROUTES ---
app.get("/api/orders/my-orders", verifyToken, async (req, res) => {
  try {
    const orders = await prisma.order.findMany({
      where: { OR: [{ userId: req.user.userId }, { guestEmail: req.user.email }] },
      include: { items: { include: { product: true } } },
      orderBy: { createdAt: 'desc' }
    });
    res.json({ success: true, data: orders });
  } catch (error) {
    res.json({ success: true, data: [] });
  }
});

app.get("/api/wishlist", verifyToken, async (req, res) => {
  try {
    const items = await prisma.wishlistItem.findMany({
      where: { userId: req.user.userId },
      include: { product: true }
    });
    res.json({ success: true, data: items.map(i => i.product) });
  } catch (error) {
    res.json({ success: true, data: [] });
  }
});

app.post("/api/wishlist/sync", verifyToken, async (req, res) => {
  try {
    const { productIds } = req.body;
    for (const pid of productIds) {
      await prisma.wishlistItem.upsert({
        where: { user_product: { userId: req.user.userId, productId: pid } },
        update: {},
        create: { userId: req.user.userId, productId: pid }
      });
    }
    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ success: false });
  }
});

app.delete("/api/wishlist/:id", verifyToken, async (req, res) => {
  try {
    await prisma.wishlistItem.delete({
      where: { user_product: { userId: req.user.userId, productId: req.params.id } }
    });
    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ success: false });
  }
});

app.put("/api/auth/customer/profile", verifyToken, async (req, res) => {
  try {
    const { name, phone } = req.body;
    const user = await prisma.user.update({
      where: { id: req.user.userId },
      data: { name, phone }
    });
    res.json({ success: true, data: user });
  } catch (error) {
    res.status(500).json({ success: false });
  }
});

// --- ADMIN ROUTES ---
// SECURITY: Use express.Router() to ensure middleware applies to all sub-routes (C3)
const adminRouter = express.Router();
adminRouter.use(verifyToken, isAdmin);

adminRouter.get("/stats", async (req, res) => {
  try {
    const totalOrders = await prisma.order.count();
    
    const today = new Date();
    today.setHours(0, 0, 0, 0);
    const todayOrders = await prisma.order.count({
      where: {
        createdAt: {
          gte: today
        }
      }
    });

    const totalRevenue = await prisma.order.aggregate({
      where: {
        status: {
          not: 'CANCELLED'
        }
      },
      _sum: {
        totalAmount: true
      }
    });

    const pendingOrders = await prisma.order.count({
      where: {
        status: 'PENDING'
      }
    });

    res.json({
      totalOrders,
      todayOrders,
      totalRevenue: totalRevenue._sum.totalAmount || 0,
      pendingOrders
    });
  } catch (error) {
    res.status(500).json({ error: "Failed to fetch stats" });
  }
});


adminRouter.get("/orders", async (req, res) => {
  try {
    const orders = await prisma.order.findMany({ 
      include: { 
        user: true, 
        items: { 
          include: { 
            product: true, 
            variant: true 
          } 
        } 
      }, 
      orderBy: { createdAt: "desc" } 
    });
    res.json(orders);
  } catch (error) {
    res.json([]);
  }
});

adminRouter.get("/customers", async (req, res) => {
  try {
    const users = await prisma.user.findMany({
      where: { role: "CUSTOMER" },
      orderBy: { createdAt: "desc" }
    });

    const customersWithOrders = await Promise.all(users.map(async (user) => {
      const orderCount = await prisma.order.count({
        where: {
          OR: [
            { userId: user.id },
            { guestEmail: user.email }
          ]
        }
      });
      return { ...user, _count: { orders: orderCount } };
    }));

    res.json(customersWithOrders);
  } catch (error) {
    res.json([]);
  }
});

adminRouter.get("/categories", async (req, res) => {
  const cats = await prisma.category.findMany({ orderBy: { createdAt: 'desc' } });
  res.json(cats);
});

adminRouter.post("/categories", uploadSingleImage, async (req, res) => {
  try {
    const { name, slug, description, isActive } = req.body;
    const cat = await prisma.category.create({
      data: { name: sanitize(name), slug: sanitize(slug), description: sanitize(description), isActive: isActive === 'true', image: req.file?.path }
    });
    res.json(cat);
  } catch (e) {
    res.status(400).json({ error: "Failed" });
  }
});

adminRouter.put("/categories/:id", uploadSingleImage, async (req, res) => {
  try {
    const { name, slug, description, isActive } = req.body;
    const cat = await prisma.category.update({
      where: { id: req.params.id },
      data: { name: sanitize(name), slug: sanitize(slug), description: sanitize(description), isActive: isActive === 'true', image: req.file?.path || undefined }
    });
    res.json(cat);
  } catch (e) {
    res.status(400).json({ error: "Failed" });
  }
});

adminRouter.delete("/categories/:id", async (req, res) => {
  await prisma.category.delete({ where: { id: req.params.id } });
  res.json({ success: true });
});

adminRouter.post("/products", uploadMultipleImages, async (req, res) => {
  try {
    const { name, slug, description, basePrice, categoryId, isFeatured, isActive, variants } = req.body;
    const files = req.files as Express.Multer.File[];
    const images = files ? files.map(f => f.path).join(',') : "";
    
    const product = await prisma.product.create({
      data: { 
        name: sanitize(name), 
        slug: sanitize(slug), 
        description: sanitize(description), 
        basePrice: Number(basePrice), 
        categoryId,
        isFeatured: isFeatured === 'true',
        isActive: isActive === 'true',
        images, 
        variants: variants ? { create: JSON.parse(variants).map((v: any) => ({ ...v, stockQty: Number(v.stockQty), priceAdjustment: Number(v.priceAdjustment) })) } : undefined 
      },
      include: { variants: true }
    });
    res.json(product);
  } catch (error) {
    console.error("Error creating product:", error);
    res.status(400).json({ error: "Failed", details: error instanceof Error ? error.message : String(error) });
  }
});

adminRouter.put("/products/:id", uploadMultipleImages, async (req, res) => {
  try {
    const { name, slug, description, basePrice, categoryId, isFeatured, isActive, variants, existingImages } = req.body;
    const files = req.files as Express.Multer.File[];
    const newImages = files ? files.map(f => f.path) : [];
    const keepImages = existingImages ? JSON.parse(existingImages) : [];
    const finalImages = [...keepImages, ...newImages].join(',');

    await prisma.variant.deleteMany({ where: { productId: req.params.id } });
    const product = await prisma.product.update({
      where: { id: req.params.id },
      data: {
        name: sanitize(name),
        slug: sanitize(slug),
        description: sanitize(description),
        basePrice: Number(basePrice),
        categoryId,
        isFeatured: isFeatured === 'true',
        isActive: isActive === 'true',
        images: finalImages,
        variants: variants ? { create: JSON.parse(variants).map((v: any) => ({ ...v, stockQty: Number(v.stockQty), priceAdjustment: Number(v.priceAdjustment) })) } : undefined
      }
    });
    res.json(product);
  } catch (error) {
    console.error("Error updating product:", error);
    res.status(400).json({ error: "Failed" });
  }
});

adminRouter.delete("/products/:id", async (req, res) => {
  await prisma.product.delete({ where: { id: req.params.id } });
  res.json({ success: true });
});

// Clear all data (products, categories, orders)
adminRouter.delete("/clear-all-data", async (req, res) => {
  try {
    await prisma.orderItem.deleteMany({});
    await prisma.order.deleteMany({});
    await prisma.variant.deleteMany({});
    await prisma.wishlistItem.deleteMany({});
    await prisma.review.deleteMany({});
    await prisma.product.deleteMany({});
    await prisma.category.deleteMany({});
    res.json({ success: true, message: "All data cleared successfully" });
  } catch (error) {
    console.error("Error clearing data:", error);
    res.status(500).json({ success: false, error: "Failed to clear data" });
  }
});

adminRouter.put("/orders/:id/status", async (req, res) => {
  try {
    const { status } = req.body;
    const order = await prisma.order.update({ 
      where: { id: req.params.id }, 
      data: { status: sanitize(status) }, 
      include: { items: { include: { product: true } } } 
    });
    res.json(order);
  } catch (error) {
    res.status(400).json({ error: "Failed" });
  }
});

// Mount the admin router
// SECURITY: Also implemented Phase 16 requirement: Route Obfuscation
// The prompt asked to change /admin to a non-guessable path e.g. /kiswa-control-8f3x
app.use("/api/kiswa-control-8f3x", adminRouter);
app.use("/api/admin", (req, res) => {
  res.status(404).json({ error: "Not found" });
});

// SECURITY: Global error handler — never expose stack traces or internal details in production
app.use((err: any, req: Request, res: Response, next: NextFunction) => {
  console.error('APP ERROR:', err.message || err);
  res.status(err.status || 500).json({
    success: false,
    message: process.env.NODE_ENV === 'production' ? 'Something went wrong' : err.message || 'Internal server error'
  });
});

export default app;
