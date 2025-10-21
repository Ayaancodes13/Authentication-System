import { Router } from "express";
import { registerUser,
    login,
    logOut,
    deleteAccount,
    forgotPassword,
    resetPassword,
    rotateTokens,
    } from "../controllers/auth.controller.js";
import { authMiddleware } from "../middlewares/auth.middleware.js";

const router = Router()

//public routes
router.route("/register").post(registerUser)
router.route("/login").post(login)
router.route("/forgot-password").post(forgotPassword)
router.route("/rotate-tokens").post(rotateTokens)
router.route("/reset-password").post(resetPassword)

//protected routes
router.route("/logOut").post(authMiddleware,logOut)
router.route("/delete-account").post(authMiddleware,deleteAccount)

export default router