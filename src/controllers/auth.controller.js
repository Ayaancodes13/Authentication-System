import { asyncHandler } from "../utils/asynchandler.js";
import { ApiResponse } from "../utils/apiresponse.js";
import { ApiError } from "../utils/apierror.js";
import { User } from "../models/user.model.js";
import { Session } from "../models/session.model.js";
import { generateAccessToken,generateRefreshToken } from "../utils/token.js";
import { sendEmail } from "../utils/sendEmail.js";
import { htmlGenerator } from "../utils/htmlGenerator.js";
import crypto from 'crypto'
import jwt from 'jsonwebtoken'

const isProduction = process.env.NODE_ENV === "production"

const cookieBaseOptions = {
  httpOnly: true,
  secure: isProduction,                 
  sameSite: isProduction ? "none" : "lax",
  path: "/",                            
}

const registerUser = asyncHandler(async(req,res)=>{
    const {userName,fullName,email,password} = req.body
    if(!userName || !fullName || !email || !password){
        throw new ApiError(400,"Provide all details")
    }

    const existingUser = await User.findOne({email})
    if(existingUser){
        throw new ApiError(401, "User already exists")
    }

    const user = await User.create({
        userName,
        fullName,
        email,
        password,
    })

    await user.save()

    const createdUser = await User.findOne({email}).select("-password")

    if(!createdUser){
        throw new ApiError(500, "Internal Server error, User couldn't be registered, please try later")
    }

    const accessToken = generateAccessToken(user)
    const refreshToken = generateRefreshToken(user)

    const refreshTokenHash = crypto.createHash("sha256").update(refreshToken).digest("hex")
    const session = await Session.create({
        userId: user._id,
        refreshTokenHash,
    })
    if(!session){
        throw new ApiError(500,"Session wasn't created")
    }

    res.cookie("refreshToken",refreshToken,{...cookieBaseOptions,maxAge: 7*24*60*60*1000})
    res.cookie("accessToken",accessToken,{...cookieBaseOptions,maxAge: 15*60*1000})

    return res
    .status(200)
    .json(
        new ApiResponse(200,{user: createdUser},"User registered successfully")
    )
})

const login = asyncHandler(async(req,res)=>{
    const {userName,email,password} = req.body
    if(!userName || !email || !password){
        throw new ApiError(400,"Provide all the details")
    }
    
    const user = await User.findOne({email}).select("-resetPasswordToken -resetPasswordExpiry")

    if(!user){
        throw new ApiError(404,"User not found")
    }
    const isPasswordCorrect = await user.isPasswordCorrect(password)
    if(!isPasswordCorrect){
        throw new ApiError(400,"Password is incorrect")
    }

    const accessToken = generateAccessToken(user)
    const refreshToken = generateRefreshToken(user)

    const refreshTokenHash = crypto.createHash("sha256").update(refreshToken).digest("hex")

    const session = await Session.create({
        userId: user._id,
        refreshTokenHash,
    })

    res.cookie("refreshToken",refreshToken,{...cookieBaseOptions,maxAge: 7*24*60*60*1000})
    res.cookie("accessToken",accessToken,{...cookieBaseOptions,maxAge: 15*60*1000})

    return res
    .status(200)
    .json(
        new ApiResponse(200,{user: user},"User logged in successfully")
    )
})

const logOut = asyncHandler(async(req,res)=>{
    const refreshToken = req.cookies?.refreshToken
    if(!refreshToken){
        throw new ApiError(400,"Refresh Token missing")
    }

    let decoded;

    try{
        decoded = jwt.verify(refreshToken,process.env.REFRESH_TOKEN_SECRET)
    }catch(err){
        throw new ApiError(400, "Invalid refresh token")
    }

    const userIdFromToken = decoded.userId
    if(!userIdFromToken){
        throw new ApiError(400,"Invalid Token")
    }
    const refreshTokenHash = crypto.createHash("sha256").update(refreshToken).digest("hex")
    const session = await Session.findOne({userId:userIdFromToken,refreshTokenHash})

    if(!(session && !session.revoked)){
        throw new ApiError(404,"Session invalid or revoked already")
    }

    session.revoked = true
    await session.save()

    res.clearCookie("refreshToken",{...cookieBaseOptions})
    res.clearCookie("accessToken",{...cookieBaseOptions})

    return res
    .status(200)
    .json(new ApiResponse(200,{},"User logged out successfully"))
})

const deleteAccount = asyncHandler(async(req,res)=>{
    const userId = req.user?._id
    await Session.deleteMany({userId: userId})

    const deletedUser = await User.findByIdAndDelete(userId)
    if(!deletedUser){
        throw new ApiError(404,"User not found")
    }

    res.clearCookie("refreshToken",{...cookieBaseOptions})
    res.clearCookie("accessToken",{...cookieBaseOptions})

    return res
    .status(200)
    .json(
        new ApiResponse(200,{},"User's account deleted successfully")
    )
})

const forgotPassword  = asyncHandler(async(req,res)=>{
        const {email} = req.body
    
        const user = await User.findOne({email:email})
        if(!user){
            throw new ApiError(404,"User not found")
        }
    
        const resetToken = await user.generatePasswordResetToken()
        const resetLink = `${process.env.CORS_ORIGIN}/reset-password/${resetToken}`
        const html = htmlGenerator(user.userName,resetLink)
        await sendEmail(user.email,html)
    
        res.json({message: "Email sent"})
    
})

const resetPassword = asyncHandler(async(req,res)=>{
    const {newPassword,token} = req.body
    if(!(newPassword && token)){
        throw new ApiError(400,"Send all details")
    }

    const hashedToken = crypto.createHash("sha256").update(token).digest("hex")

    const user = await User.findOne({
        resetPasswordToken: hashedToken,
        resetPasswordExpiry: { $gt: Date.now()}
    })
    if(!user){
        throw new ApiError(400,"Invalid or expired Password Reset Token")
    }

    user.password = newPassword
    user.resetPasswordToken = undefined
    user.resetPasswordExpiry= undefined

    await user.save()

    await Session.deleteMany({userId: user._id})

    res.clearCookie("accessToken",{...cookieBaseOptions})
    res.clearCookie("refreshToken",{...cookieBaseOptions})

    return res
    .status(200)
    .json(
        new ApiResponse(200,{},"Password reset successfully")
    )

})

const rotateTokens = asyncHandler(async(req,res)=>{
    const oldRefreshToken = req.cookies?.refreshToken

    if(!oldRefreshToken){
        throw new ApiError(400,"Refresh Token is missing")
    }

    let decoded;

    try{
        decoded = jwt.verify(oldRefreshToken, process.env.REFRESH_TOKEN_SECRET)
    }catch{
        throw new ApiError(400,"Invalid Refresh Token")
    }

    const oldTokenHash = crypto.createHash("sha256").update(oldRefreshToken).digest("hex")

    const user = await User.findById(decoded.userId)
    const session = await Session.findOne({
        userId: user._id,
        refreshTokenHash: oldTokenHash
    })

    if(!(user && session)){
        throw new ApiError(404,"Invalid token")
    }

    const accessToken = generateAccessToken(user)
    const newRefreshToken = generateRefreshToken(user)

    const newTokenHash = crypto.createHash("sha256").update(newRefreshToken).digest("hex")

    session.refreshTokenHash = newTokenHash
    await session.save()

    res.cookie("refreshToken",newRefreshToken,{...cookieBaseOptions,maxAge: 7*24*60*60*1000})
    res.cookie("accessToken",accessToken,{...cookieBaseOptions,maxAge: 15*60*1000})

    return res
    .status(200)
    .json(
        new ApiResponse(200,{}, "Tokens rotated successfully")
    )
})


export {
    registerUser,
    login,
    logOut,
    deleteAccount,
    forgotPassword,
    resetPassword,
    rotateTokens,
}