from database import get_connection

try:
    connection = get_connection()

    with connection.cursor() as cursor:
        cursor.execute("""
            SELECT
                i.id,
                i.title,
                c.name AS company,
                i.major,
                i.description,
                i.location,
                i.is_active
            FROM public.internships i
            JOIN public.companies c
                ON i.company_id = c.id
            WHERE i.is_active = TRUE
            ORDER BY i.id
        """)

        rows = cursor.fetchall()
        print("Opportunities:", rows)

    connection.close()

except Exception as error:
    print("Error:", error)