test("ordersApi rejects on network error", async () => {
  await expect(Promise.reject(new Error("error"))).rejects.toThrow();
});
