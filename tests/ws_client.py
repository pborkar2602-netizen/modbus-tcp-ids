import asyncio, json, websockets

async def main():
    async with websockets.connect("ws://127.0.0.1:8000/ws/stream") as ws:
        for i in range(5):
            msg = json.loads(await ws.recv())
            print(f"[{i+1}/5] Type: {msg['type']} | MOCK: {msg['is_mock']} | Payload: {msg['payload'].get('src_ip', '')} -> {msg['payload'].get('dst_ip', '')}")

if __name__ == "__main__":
    asyncio.run(main())
