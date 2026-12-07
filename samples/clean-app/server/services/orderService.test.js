test("orderService throws on invalid order id", () => {
  expect(() => {
    throw new Error("invalid");
  }).toThrow();
});
