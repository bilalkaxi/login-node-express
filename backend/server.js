//Dependencies
const express = require('express')
// const prisma = require('../prismaClient')
const bcrypt = require('bcrypt')
const jwt = require("jsonwebtoken")
const dotenv = require('dotenv')
const cors = require('cors')
const { PrismaClient } = require('@prisma/client');
const prisma = new PrismaClient();
dotenv.config();
const app = express();
//OAuth
const passport = require("passport");
const Google = require("passport-google-oauth20").Strategy;
const Github = require("passport-github2").Strategy;
const session = require("express-session");
//modules
const authMiddleware = require("./middlware/auth");
const logger = require("./middlware/logger");
const errorHandler = require("./middlware/error")
const { Strategy } = require('passport-github2')
//middlewares
app.use(logger);
app.use(express.json());
app.use(cors({
    origin: "*",
    methods: ["GET", "POST"],
    allowedHeaders: ["Content-Type", "Authorization"]
}))
//session Setup
app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false
}));

app.use(passport.initialize());
app.use(passport.session());
//Serialize / Deserialize
passport.serializeUser((user, done) => {
    done(null, user.id);
})

passport.deserializeUser(async (id, done) => {
    const user = await prisma.user.findUnique({ where: { id } });
    done(null, user);
});
//Google
passport.use(new Google({
    clientID: process.env.GOOGLE_ID,
    clientSecret: process.env.GOOGLE_SECRET,
    callbackURL: "/auth/google/callback"
},
    async (accesToken, refreshToken, profile, done) => {
        let user = await prisma.user.findUnique({
            where: { providerId: profile.id }
        });

        if (!user) {
            user = await prisma.user.create({
                data: {
                    email: profile.emails[0].value,
                    provider: "google",
                    providerId: profile.id
                }
            })
        }
        done(null, user);
    }
))
//Auth Routes
app.get("/auth/google",
    passport.authenticate("google", { scope: ["profile", "email"] })
);
app.get("/auth/google/callback",
    passport.authenticate("google", { failureRedirect: "/login.html" }),
    (req, res) => {
        res.redirect("/profile.html")
    }
)
app.get("/logout", (req, res) => {
    req.logout(() => {
        res.redirect("/");
    })
})
//profile
app.get("/profile", authMiddleware, async (req, res) => {
    const user = await prisma.user.findUnique({
        where: { id: req.user.userId },
        select: { id: true, email: true }
    });
    res.json(user);
})
//Register
app.post("/register", async (req, res) => {
    const { email, password } = req.body;

    const hashedPass = await bcrypt.hash(password, 10);

    try {
        const user = await prisma.user.create({
            data: {
                email,
                password: hashedPass,
            },
        });

        res.json({ message: "User Created" });
    } catch (error) {
        res.status(400).json({ error: "User already Exists" })
    }
});

//Login
app.post("/login", async (req, res) => {
    const { email, password } = req.body;
    const user = await prisma.user.findUnique({
        where: { email },
    });

    if (!user) return res.status(401).json({ error: "Invalid Credentials" })

    const valid = await bcrypt.compare(password, user.password);

    if (!valid) return res.status(401).json({ error: "Invalid !" });

    const token = jwt.sign({ userId: user.id }, process.env.JWT_SECRET, { expiresIn: "1h", });

    res.json({ token });
});

app.use(errorHandler);

app.listen(3000, () => {
    console.log(`http://localhost:3000`);
})