export type OnboardingGoal = "protect" | "clean_room" | "sos";

/** Куда перейти после закрытия знакомства. Без значения — остаться где были. */
export type OnboardingExit = "overview" | "connect" | undefined;
