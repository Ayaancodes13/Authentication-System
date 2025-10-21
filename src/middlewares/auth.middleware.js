import jwt from 'jsonwebtoken'
import { ApiError } from '../utils/apierror.js'

export const authMiddleware = async (req,res,next)=>{
    const accessToken = req.cookies?.accessToken
    if(!accessToken){
        throw new ApiError(400,"Access Token is missing")
    }

    try {
        const decoded = jwt.verify(accessToken,process.env.ACCESS_TOKEN_SECRET)
        req.user = decoded
        next()
    } catch (error) {
        if(error.name === "ExpiredAccessToken"){
            throw new ApiError(400,"Access Token expired")
        }

        throw new ApiError(400,"Invalid access token")
    }
}