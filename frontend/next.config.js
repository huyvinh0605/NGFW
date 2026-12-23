/** @type {import('next').NextConfig} */
const nextConfig = {
  distDir: process.env.ENEL_DEV_MODE === '1' ? '.next-dev' : '.next',
  async rewrites() {
    return {
      fallback: [{
        source: '/api/:path*',
        destination: 'http://localhost:3000/api/:path*',
      }],
    };
  },
  images: {
    domains: ['localhost'],
  },
}

module.exports = nextConfig 
