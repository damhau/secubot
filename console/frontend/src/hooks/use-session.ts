import { api } from "@/api/client"

export const useSession = () => api.useQuery("get", "/api/v1/session", {}, { staleTime: 60_000 })

/** The backend refuses changes by viewers; this only hides buttons that can't work. */
export const useCanChange = () => useSession().data?.role === "admin"
