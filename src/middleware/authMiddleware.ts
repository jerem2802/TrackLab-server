import { Request, Response, NextFunction } from 'express'
import jwt from 'jsonwebtoken'
import dotenv from 'dotenv'

dotenv.config()

// Définition du type du payload attendu dans le token
interface JwtPayload {
  id: string
  email: string
}

// Extension du type Request pour inclure req.user
declare module 'express' {
  export interface Request {
    user?: JwtPayload
  }
}

export function authenticateToken(req: Request, res: Response, next: NextFunction) {
  const authHeader = req.headers['authorization']
  const token = authHeader && authHeader.split(' ')[1]

  if (!token) {
    return res.status(401).json({ error: '⛔️ Token manquant' })
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET!) as JwtPayload
    req.user = decoded
    next()
  } catch (err) {
    return res.status(403).json({ error: '⛔️ Token invalide' })
  }
}
