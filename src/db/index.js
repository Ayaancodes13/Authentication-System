import mongoose from "mongoose"
export const connectDB = async ()=>{
    try {
        const connectionInstance = await mongoose.connect(process.env.MONGODB_URI,{
            dbName: process.env.DB_NAME
        })

        console.log("Database connected")
    } catch (error) {
        console.error("Database connection failed: ",error.message)
        process.exit(1)
    }
}