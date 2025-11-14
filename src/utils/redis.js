import Redis from "ioredis";

const redisClient = new Redis(process.env.REDIS_URL)

export const TTL = {
    USER_EXPIRY : 2*60*60,
    REFRESH_EXPIRY : 7*24*60*60,
}

const setCache = async(key,value,ttl)=>{
    await redisClient.set(key,JSON.stringify(value),"EX",ttl)
}

const getCache = async(key)=>{
    const data = await redisClient.get(key)
    data ? JSON.parse(data) : null
}

const deleteCache = async(key)=>{
    await redisClient.del(key)
}

const existsCache = async(key)=>{
    return await redisClient.exists(key)
}

const deleteByPattern = async(pattern)=>{
    const stream = redisClient.scanStream({
        match: pattern,
        count: 100
    })

    stream.on("data",async (keys)=>{
        if(keys.length){
            await redisClient.del(...keys)
        }
    })

    return new Promise((resolve)=> stream.on("end",resolve))
}

export {
    setCache,
    getCache,
    deleteCache,
    existsCache,
    deleteByPattern
}