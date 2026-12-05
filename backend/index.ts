import express from "express";
import jwt from "jsonwebtoken";
import bcrypt from "bcrypt";
import zod from "zod";
import "dotenv/config.js";

import { prisma } from "./db";

const app = express();
app.use(express.json());

const signupSchema = zod.object({
  username: zod.string().min(4),
  password: zod.string().min(8),
  gender: zod.enum(["Male", "Female", "Other"]),
  channelName: zod.string().min(1),
});
const signinSchema = zod.object({
  username: zod.string().min(4),
  password: zod.string().min(8),
});

const secret_key = process.env.SECRET_KEY!;

app.post("/api/signup", async (req, res) => {
  try {
    const { data, success, error } = signupSchema.safeParse(req.body);

    if (!success) {
      return res.status(411).send({
        message: "Incorrect Inputs",
        error: error.message,
      });
    }

    const { username, password, gender, channelName } = data;

    // check user is already exist

    const existing = await prisma.user.findFirst({ where: { username } });

    if (existing) {
      return res.status(409).json({ error: "Username already token" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = await prisma.user.create({
      data: { username, password: hashedPassword, gender, channelName },
    });

    // generate a token
    const token = jwt.sign(
      {
        userId: user.id,
      },
      secret_key,
    );

    res.cookie("user-cookie", token, {
      sameSite: "none",
      maxAge: 7 * 24 * 60 * 60,
      httpOnly: true,
    });

    return res.status(200).json({
      message: "Account is successFully created",
    });
  } catch (error) {
    return res.status(500).json({
      message: "Internal server Error",
    });
  }
});

app.post("/api/signin", async (req, res) => {
  try {
    const { data, success, error } = signinSchema.safeParse(req.body);

    if (!success) {
      return res.status(411).send({
        message: "Incorrect Inputs",
        error: error.message,
      });
    }

    const { username, password } = data;

    // check user is already exist

    const user = await prisma.user.findFirst({ where: { username } });

    if (!user) {
      return res.status(409).json({ error: "No user found" });
      
    }
    
    const valid = await bcrypt.compare(password, user.password);
    if(!valid){
        return res.status(401).json({ error: "Invalid credentials" });
    }

    // generate a token
    const token = jwt.sign(
      {
        userId: user.id,
      },
      secret_key,
    );

    res.cookie("user-cookie", token, {
      sameSite: "none",
      maxAge: 7 * 24 * 60 * 60,
      httpOnly: true,
    });

    return res.status(200).json({
      message: "Logged In",
    });
  } catch (error) {
    return res.status(500).json({
      message: "Internal server Error",
    });
  }
});

app.get("/api/videos", async(req, res)=>{
    const video = await prisma.uploads.findMany({
        include:{
            user:{select:{id:true, channelName:true, profilePicture:true}}
        },
        orderBy:{createdAt:"desc"}
    });

    res.json(video);
})
app.get("/api/videos/:id", async(req, res)=>{
    const video = await prisma.uploads.findUnique({
        where:{id:req.params.id},
        include:{
            user:{select:{id:true, channelName:true, profilePicture:true, subscriberCount:true}}
        },
    });

    if(!video){
        return res.status(404).json({error:"Video not found"})
    }

    

    res.json(video);
})


app.listen(3000);
