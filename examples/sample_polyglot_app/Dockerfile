FROM golang:1.22-alpine AS builder
WORKDIR /app
COPY . .

FROM node:20-slim
WORKDIR /srv
COPY . .
