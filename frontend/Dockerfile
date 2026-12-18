FROM node:22.24.0-alpine3.24
RUN apk upgrade --no-cache
WORKDIR /app
COPY package.json .
RUN npm install
COPY . .
EXPOSE 5173
CMD ["npm", "run", "dev"]
